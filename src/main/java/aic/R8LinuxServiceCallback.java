package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeServiceEvidenceRegistry.Ticket;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;

/** Independent controller readback at a stopped, linked DP09 private service adapter entry. */
final class R8LinuxServiceCallback {
    static final String SYMBOL_PREFIX="aic_d20_service_callback_";
    static final String SYMBOL_ID_PREFIX="native-service-callback-";
    private static final long WORD_FRAME_HEADER=64L<<32|1;
    private static final long CONTEXT_MAGIC=ByteBuffer.wrap("AICRT\0\1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    @FunctionalInterface interface ReadMemory {byte[] read(long address,int count)throws IOException;}
    interface RootedPath {
        Path root();byte[] relative();R8LinuxServiceEffects.OpenAdmission admission();
        long rootHandle();long rootGeneration();long rootScope();long rootLifetime();long pathAddress();long pathExtent();
    }
    record FileIdentityObservation(Path root,byte[] relative,R8LinuxServiceEffects.OpenAdmission admission,long rootHandle,long rootGeneration,long rootScope,long rootLifetime,long pathAddress,long pathExtent) implements RootedPath {
        FileIdentityObservation{Objects.requireNonNull(root);relative=relative.clone();Objects.requireNonNull(admission);}
        @Override public byte[] relative(){return relative.clone();}
    }
    record DeleteRefusal(R8NativeFileBroker.Failure failure,Ref evidence,int nativeErrno){
        DeleteRefusal(R8NativeFileBroker.Failure failure,Ref evidence){this(failure,evidence,0);}
        DeleteRefusal{Objects.requireNonNull(failure);Objects.requireNonNull(evidence);require(nativeErrno>=0,"Actual prestart observed native errno differs");}
    }
    record FileDelete(Path root,byte[] relative,R8LinuxServiceEffects.OpenAdmission admission,long rootHandle,long rootGeneration,long rootScope,long rootLifetime,long pathAddress,long pathExtent,
                      R8LinuxServiceEffects.IdentityKey identityKey,IdentityClaim identityClaim,DeleteRefusal refusal) implements RootedPath {
        FileDelete{Objects.requireNonNull(root);relative=relative.clone();require((admission==null)!=(refusal==null),"Actual delete admission or known prestart refusal required");require((identityKey==null)==(identityClaim==null),"Actual delete lease and claim availability differ");}
        @Override public byte[] relative(){return relative.clone();}
    }
    record ClaimBytes(long descriptor,long address,long length,long extent,long charge,long evidence){}
    record IdentityClaim(ClaimBytes observation,ClaimBytes root,ClaimBytes digest,long lease,long generation,long row,long expiry,long charge,long evidence,Ref proof){}
    record FileOpen(Path root,byte[] relative,R8LinuxServiceEffects.OpenMode mode,R8LinuxServiceEffects.OpenAdmission admission,long handleTypeIndex,
                    long rootHandle,long rootGeneration,long rootScope,long rootLifetime,long pathAddress,long pathExtent) implements RootedPath {
        FileOpen{Objects.requireNonNull(root);relative=relative.clone();Objects.requireNonNull(mode);Objects.requireNonNull(admission);}
        @Override public byte[] relative(){return relative.clone();}
    }
    record OpenHandle(long descriptor,long handleScope,long lifetime,long registrationEvidence,Ref evidence){}
    record CountedBuffer(long descriptor,long typeIndex,long allocation,long generation,long offset,long address,long extent,long requested,
                         long pinLease,long pinObservation,long backingCharge,long scope,long actor,long sourceSite,boolean receiving,Ref evidence){
        CountedBuffer{Objects.requireNonNull(evidence);require(requested>=0&&extent>=requested&&actor>0&&scope>0&&typeIndex>0&&sourceSite>0,"Actual counted buffer admission differs");
            require(requested==0?pinLease==0&&pinObservation==0&&address==0:descriptor>0&&allocation>0&&generation>0&&address>0&&pinLease>0&&pinObservation>0&&backingCharge>0,"Actual bounded pin or zero-count buffer differs");}
    }

    record Source(Ref evidence,Ref typedIr,String siteIdentity,R8EffectBroker.EffectKey effect,R8LinuxServiceEffects.HandleKey handle,
                  long handleDescriptor,long actor,long actorGeneration,long scope,long worker,long workerGeneration,long semanticSequence,long ordinal,long outcomeReservation,long outcomeSequence,
                  long token,long tokenPayload,long domain,long sequence,long predecessor,Map<String,Object> canonicalToken,Ref inputValues,Ref authority,Ref predecessorRef,FileOpen open,CountedBuffer counted,FileIdentityObservation identityObservation,FileDelete delete){
        RootedPath rooted(){return open!=null?open:identityObservation!=null?identityObservation:delete;}
        Source{for(Object v:List.of(evidence,typedIr,siteIdentity,effect,inputValues,authority))Objects.requireNonNull(v);require((open==null?0:1)+(identityObservation==null?0:1)+(delete==null?0:1)<=1,"Actual rooted service source has multiple file modes");if(open==null&&identityObservation==null&&delete==null)Objects.requireNonNull(handle);canonicalToken=Map.copyOf(canonicalToken);}
        Source(Ref evidence,Ref typedIr,String siteIdentity,R8EffectBroker.EffectKey effect,R8LinuxServiceEffects.HandleKey handle,
            long handleDescriptor,long actor,long actorGeneration,long scope,long worker,long workerGeneration,long semanticSequence,long ordinal,long outcomeReservation,long outcomeSequence,
            long token,long tokenPayload,long domain,long sequence,long predecessor,Map<String,Object> canonicalToken,Ref inputValues,Ref authority,Ref predecessorRef){
            this(evidence,typedIr,siteIdentity,effect,handle,handleDescriptor,actor,actorGeneration,scope,worker,workerGeneration,semanticSequence,ordinal,outcomeReservation,outcomeSequence,token,tokenPayload,domain,sequence,predecessor,canonicalToken,inputValues,authority,predecessorRef,null,null,null,null);
        }
        Source(Ref evidence,Ref typedIr,String siteIdentity,R8EffectBroker.EffectKey effect,R8LinuxServiceEffects.HandleKey handle,
            long handleDescriptor,long actor,long actorGeneration,long scope,long worker,long workerGeneration,long semanticSequence,long ordinal,long outcomeReservation,long outcomeSequence,
            long token,long tokenPayload,long domain,long sequence,long predecessor,Map<String,Object> canonicalToken,Ref inputValues,Ref authority,Ref predecessorRef,FileOpen open){
            this(evidence,typedIr,siteIdentity,effect,handle,handleDescriptor,actor,actorGeneration,scope,worker,workerGeneration,semanticSequence,ordinal,outcomeReservation,outcomeSequence,token,tokenPayload,domain,sequence,predecessor,canonicalToken,inputValues,authority,predecessorRef,open,null,null,null);
        }
    }
    record Successor(long token,long tokenPayload,long originalState,Ref evidence,Map<String,Object> canonicalToken){
        Successor{Objects.requireNonNull(evidence);canonicalToken=Map.copyOf(canonicalToken);}
    }
    record Diagnostic(String code,String category,long categoryTag,String nativeCode,long codeDescriptor,long nativeDescriptor,Ref evidence){
        Diagnostic{Objects.requireNonNull(code);Objects.requireNonNull(category);Objects.requireNonNull(nativeCode);Objects.requireNonNull(evidence);}
    }
    interface SourceAuthority {
        List<R8LinuxLinkMeter.CallbackRegion> writable();
        Source observe(Invocation actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException;
        default Map<R8LinuxServiceRuntimeRoot.Role,R8LinuxServiceRuntimeRoot.Backing> reserveTerminalRoles(Source actual,Map<R8LinuxServiceRuntimeRoot.Role,long[]> shapes,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual service terminal allocation unavailable");}
        default Ref observeTerminalRelease(Source actual,R8LinuxServiceRuntimeRoot.Backing backing,long observation,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual service terminal release unavailable");}
        long identity(R8LinuxLinkMeter.CallbackAccess memory)throws IOException;
        Ref begin(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException;
        default void reserveOpenHandle(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual file capability reservation unavailable");}
        default OpenHandle publishOpenHandle(Source actual,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual file capability issuance unavailable");}
        default Ref holdUnknownClose(Source source,long sourceSite,Ref observation,Ref backendHold,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual owned close UNKNOWN custody unavailable");}
        default Ref retireClosedHandle(Source actual,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual file capability retirement unavailable");}
        Successor settle(Source actual,long event,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException;
        default Successor rejectUnstarted(Source actual,R8LinuxServiceEffects.Result refusal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual unstarted service-token continuation unavailable");}
        default Ref captureCountedRemainder(Source actual,R8LinuxLinkMeter.CallbackAccess memory,long count)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual receive remainder observation unavailable");}
        default Ref holdUnknownCounted(Source actual,R8LinuxLinkMeter.CallbackAccess memory,Ref controllerObservation,Ref backendHold,boolean holdHandle)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual counted UNKNOWN custody unavailable");}
        default Ref verifyCountedPrefix(Source actual,R8LinuxLinkMeter.CallbackAccess memory,byte[] expected,long count)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual counted prefix verification unavailable");}
        default Ref verifyCountedRelease(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual counted pin settlement unavailable");}
        default Successor zeroCounted(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual zero-count token transfer unavailable");}
        default Successor rejectCounted(Source actual,R8LinuxServiceEffects.Result refusal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual counted refusal token transfer unavailable");}
        default DeleteRefusal deleteStartCapacity(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual delete start resource preflight unavailable");}
        default Ref reserveDeleteRefusalDiagnostic(Source actual,DeleteRefusal refusal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual delete refusal descriptor reservation unavailable");}
        default Ref reserveDiagnostic(Source actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual diagnostic reservation unavailable");}
        default Diagnostic diagnostic(Source actual,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual diagnostic publication unavailable");}

        default IdentityClaim publishFileIdentity(Source source,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual immutable file identity claim unavailable");}
        default Ref retireDeletedIdentity(Source source,R8LinuxServiceEffects.Result terminal,long retirementId,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual deleted file identity retirement unavailable");}
        default Ref holdUnknownOpen(Source source,long sourceSite,Ref observation,Ref backendHold,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual rooted open UNKNOWN custody unavailable");}
        default Ref holdUnknownDelete(Source source,R8LinuxServiceEffects.Result terminal,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual rooted delete UNKNOWN custody unavailable");}
        Ref verifyPublication(Source actual,Invocation publication,R8LinuxLinkMeter.CallbackAccess memory)throws IOException;
    }
    static final class Controller implements R8LinuxLinkMeter.CallbackHandler {
        private R8LinuxServiceTerminalPublisher publisher;
        private final SourceAuthority authority;
        Controller(R8LinuxStartupCoordinator.Target target,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,R8NativeServiceEffectBackend backend,
                   R8NativeServiceTerminalInstallation installation,Bound bound,SourceAuthority authority,long deadline){
            this(R8NativeServiceTerminalContext.fromLinux(target),lease,registry,backend,installation,bound,authority,deadline);
        }
        Controller(R8NativeServiceTerminalContext context,R8EffectBroker.Lease lease,R8NativeServiceEvidenceRegistry registry,R8NativeServiceEffectBackend backend,
                   R8NativeServiceTerminalInstallation installation,Bound bound,SourceAuthority authority,long deadline){
            this.authority=Objects.requireNonNull(authority);publisher=new R8LinuxServiceTerminalPublisher(context,lease,registry,backend,installation,bound,authority,deadline);
        }
        List<R8LinuxLinkMeter.CallbackRegion> writable(){var ranges=new ArrayList<>(publisher.writable());ranges.addAll(authority.writable());return ranges.stream().distinct().toList();}
        @Override public R8LinuxLinkMeter.CallbackResult invoke(R8LinuxLinkMeter.CallbackEntry actual,R8LinuxLinkMeter.CallbackAccess memory)throws IOException{if(publisher.retired())publisher=publisher.next(actual,memory);return publisher.invoke(actual,memory);}
    }
    record Region(long address,long extent){
        Region{require(address>0&&extent>0&&Math.addExact(address,extent)>address,"Actual callback registered region unavailable");}
        long end(){return Math.addExact(address,extent);}
    }
    record Placement(long function,Region context,Region plan,Region arguments,Region argumentBitmap,Region result,Region resultBitmap,long instance){
        Placement{
            require(function>0&&instance>0,"Actual linked callback or runtime instance unavailable");
            List<Region> regions=List.of(context,plan,arguments,argumentBitmap,result,resultBitmap);
            for(int i=0;i<regions.size();i++)for(int j=0;j<i;j++)
                require(regions.get(i).address()>=regions.get(j).end()||regions.get(j).address()>=regions.get(i).end(),"Actual private callback regions overlap");
        }
    }
    private record WordLayout(Ref ref,List<String> ids,long frameBytes,long bitmapBytes){
        WordLayout{ids=List.copyOf(ids);}
    }
    static final class Bound {
        private final R8NativeStartupSources.ServiceSite site;
        private final String name,symbol;
        private final Ref callbackRegistration,transport,runtime;
        private final byte[] immutable;
        private final WordLayout args,result;
        private final long liveMask;
        private final Placement placement;
        private Bound(R8NativeStartupSources.ServiceSite site,String name,String symbol,Ref callbackRegistration,Ref transport,Ref runtime,
                      byte[] immutable,WordLayout args,WordLayout result,long liveMask,Placement placement){
            this.site=site;this.name=name;this.symbol=symbol;this.callbackRegistration=callbackRegistration;this.transport=transport;this.runtime=runtime;
            this.immutable=immutable.clone();this.args=args;this.result=result;this.liveMask=liveMask;this.placement=placement;
        }
        String symbol(){return symbol;}
        String name(){return name;}
        Placement placement(){return placement;}
        byte[] immutablePlan(){return immutable.clone();}
    }
    static final class Invocation {
        private final Bound bound;
        private final Map<String,Long> arguments;
        private final byte[] resultBytes,resultBitmap;
        private boolean consumed,published;
        private Invocation(Bound bound,Map<String,Long> arguments,byte[] resultBytes,byte[] resultBitmap){
            this.bound=bound;this.arguments=Map.copyOf(arguments);this.resultBytes=resultBytes.clone();this.resultBitmap=resultBitmap.clone();
        }
        Map<String,Long> arguments(){return arguments;}
        byte[] originalResult(){return resultBytes.clone();}
        byte[] originalBitmap(){return resultBitmap.clone();}
        List<String> resultWords(){return bound.result.ids();}
        Ref transport(){return bound.transport;}
        long sourceSite(){return bound.site.numericId();}
        long word(String key){return R8LinuxServiceCallback.word(this,key);}
        long phase(){return word("phase");}
        BigInteger ticket(){return unsigned(word("ticket"));}
        long frame(){return word("frame");}
        long bitmap(){return word("bitmap");}
        /** Retain the actual non-owning typed staging frame before any SSA
         * publication. The protected placement is independently registered at
         * bootstrap; the target's callback arguments cannot select a substitute. */
        Ref captureProjection(R8GuardSupervisor supervisor,R8NativeServiceTerminalInstallation installed,ReadMemory memory,Ref actualTicket)throws IOException{
            require(phase()==R8LinuxStreamServiceIssuer.CLAIM&&installed.site().source().equals(bound.site),"Actual typed capture callback source differs");
            supervisor.verifyControllerNativeProof(installed.physicalRegistration());supervisor.verifyControllerNativeProof(actualTicket);
            Map<String,Object> admission=read(supervisor,actualTicket);
            require("ACTUAL_NATIVE_SERVICE_TERMINAL_TICKET_RESERVATION".equals(admission.get("kind"))&&ticket().toString().equals(Json.object(admission.get("key")).get("ticket_id"))&&Long.toString(sourceSite()).equals(Json.object(admission.get("key")).get("source_site")),"Actual protected typed capture ticket differs");
            var frameBacking=installed.site().regions().get(R8LinuxServiceRuntimeRoot.Role.CAPTURE_FRAME);
            var bitmapBacking=installed.site().regions().get(R8LinuxServiceRuntimeRoot.Role.CAPTURE_BITMAP);
            require(frameBacking!=null&&bitmapBacking!=null&&frameBacking.region().address().longValueExact()==frame()&&bitmapBacking.region().address().longValueExact()==bitmap(),"Actual capture frame outside independently admitted backing");
            Map<String,Object> helper=read(supervisor,bound.site.plan().helper());Ref layout=reference(helper,"result_layout_ref");
            Map<String,Object> shape=read(supervisor,layout);long bytes=R8Budget.unsigned(shape.get("total_bytes")),bitmapBytes=R8Budget.unsigned(shape.get("init_bitmap_bytes")),payload=R8Budget.unsigned(shape.get("payload_bytes"));
            require("AIC.ValueFrameLayout/1".equals(shape.get("schema"))&&bytes==frameBacking.region().bytes()&&bitmapBytes==bitmapBacking.region().bytes(),"Actual non-owning typed capture extent differs");
            byte[] frameImage=memory.read(frame(),Math.toIntExact(bytes)),bitmapImage=memory.read(bitmap(),Math.toIntExact(bitmapBytes));
            require(frameImage!=null&&frameImage.length==bytes&&bitmapImage!=null&&bitmapImage.length==bitmapBytes,"Actual typed capture bytes unavailable");
            var header=buffer(frameImage);require(header.getLong(0)==WORD_FRAME_HEADER&&hash(frameImage,8,layout)&&header.getLong(40)==payload&&header.getLong(48)==bitmap()&&header.getLong(56)==bound.placement.instance(),"Actual non-owning typed capture header differs");
            require(Arrays.equals(frameImage,memory.read(frame(),frameImage.length))&&Arrays.equals(bitmapImage,memory.read(bitmap(),bitmapImage.length)),"Actual stopped typed capture changed during observation");
            Ref frameRef=supervisor.retainNativeWitnessBytes("linux-service-projection-frame","application/octet-stream",frameImage);
            Ref bitmapRef=supervisor.retainNativeWitnessBytes("linux-service-projection-bitmap","application/octet-stream",bitmapImage);
            return supervisor.retainMetadata("native-service-projection-readback",Json.obj("kind","ACTUAL_NATIVE_SERVICE_PROJECTION_FRAME_READBACK","actual_ticket_reservation_ref",actualTicket.wire(),"actual_provider_registration_ref",installed.physicalRegistration().wire(),"actual_layout_ref",layout.wire(),"actual_frame_ref",frameRef.wire(),"actual_bitmap_ref",bitmapRef.wire(),"actual_frame_backing_receipt",Long.toString(frameBacking.receipt()),"actual_bitmap_backing_receipt",Long.toString(bitmapBacking.receipt()),"actual_effect_event_id",Long.toUnsignedString(word("event")),"actual_result_tag",Long.toUnsignedString(word("tag")),"actual_raw_non_owning_readback",true));
        }
        /** Publish only complete independently retained controller words. The
         * payload is made visible before the initialization bitmap. A failed
         * compare or readback leaves the invocation unresolved. */
        Ref publish(R8GuardSupervisor supervisor,R8LinuxLinkMeter.CallbackAccess memory,Map<String,Long> words,Ref actualPhase)throws IOException{
            require(!published&&words.keySet().equals(new LinkedHashSet<>(bound.result.ids())),"Actual callback response population differs or was already published");
            supervisor.verifyControllerNativeProof(actualPhase);
            String lease=Json.text(supervisor.readNativeAdmissionContent(actualPhase).get("lease_id"));
            require(!lease.isEmpty(),"Actual callback phase lease unavailable");
            Placement p=bound.placement;byte[] response=resultBytes.clone(),bitmap=resultBitmap.clone();
            ByteBuffer payload=buffer(response);for(int i=0;i<bound.result.ids().size();i++)payload.putLong(64+8*i,words.get(bound.result.ids().get(i)));
            Arrays.fill(bitmap,(byte)0xff);
            require(Arrays.equals(resultBytes,read(memory::read,p.result()))&&Arrays.equals(resultBitmap,read(memory::read,p.resultBitmap())),"Actual callback result frame changed before publication");
            published=true;
            memory.compareAndWrite(p.result().address(),resultBytes,response);
            require(Arrays.equals(response,read(memory::read,p.result())),"Actual callback response payload readback differs");
            memory.compareAndWrite(p.resultBitmap().address(),resultBitmap,bitmap);
            byte[] actual=read(memory::read,p.result()),actualBitmap=read(memory::read,p.resultBitmap());
            require(Arrays.equals(response,actual)&&Arrays.equals(bitmap,actualBitmap),"Actual callback response publication readback differs");
            verifyFrame(bound.result,actual,actualBitmap,p.resultBitmap(),p.instance(),true);
            return supervisor.retainMetadata("linux-native-service-callback-response",Json.obj("kind","ACTUAL_LINUX_NATIVE_SERVICE_CALLBACK_RESPONSE","lease_id",lease,"source_site",Long.toString(sourceSite()),"actual_callback_registration_ref",bound.callbackRegistration.wire(),"actual_transport_ref",bound.transport.wire(),"actual_phase_ref",actualPhase.wire(),"actual_result_address",Long.toString(p.result().address()),"actual_result_bitmap_address",Long.toString(p.resultBitmap().address()),"actual_result_sha256",Archive.sha256(actual),"actual_bitmap_sha256",Archive.sha256(actualBitmap),"actual_publication_readback_verified",true));
        }
    }

    /** Select the exact callback from the retained provider's independent endpoint registry and bind the actual placed mapping. */
    static Bound bind(R8GuardSupervisor supervisor,R8NativeStartupSources.ServiceSite site,String actualSymbol,long actualAddress,
                      Placement placement,R8Product.Target target){
        Objects.requireNonNull(supervisor);Objects.requireNonNull(site);Objects.requireNonNull(placement);
        require(actualAddress==placement.function()&&target!=null,"Actual service callback target or address differs");
        var pins=site.plan().pinned();Ref endpoint=pins.get("endpoint_registry_ref"),runtime=pins.get("runtime_profile_ref");
        require(endpoint!=null&&runtime!=null,"Actual retained endpoint/runtime registry unavailable");
        Map<String,Object> registry=read(supervisor,endpoint);same(registry,"service_binding_ref",content(pins.get("service_binding_ref")));
        same(registry,"source_helper_ref",content(site.plan().helper()));List<Map<String,Object>> callbacks=Json.array(registry.get("callbacks")).stream().map(Json::object)
                .filter(row->actualSymbol.equals(row.get("callback_symbol_id"))).toList();
        require(callbacks.size()==1,"Actual linked terminated callback absent or ambiguous in retained endpoint registration");
        Map<String,Object> row=callbacks.get(0);String name=Json.text(row.get("callback_symbol_name"));
        require(actualSymbol.startsWith(SYMBOL_ID_PREFIX)&&actualSymbol.substring(SYMBOL_ID_PREFIX.length()).matches("[0-9a-f]{64}")&&
                name.equals(SYMBOL_PREFIX+actualSymbol.substring(SYMBOL_ID_PREFIX.length())),"Actual callback symbol identity differs");
        Ref registration=reference(row,"actual_callback_registration_ref"),transport=reference(row,"actual_transport_ref"),plan=reference(row,"immutable_plan_ref");
        Ref args=reference(row,"argument_layout_ref"),result=reference(row,"result_layout_ref");
        Map<String,Object> registered=read(supervisor,registration),contract=read(supervisor,transport);
        same(registered,"schema","AIC.NativeRegisteredServiceSymbol/1");same(registered,"state","REGISTERED");same(registered,"role","ENDPOINT_ADAPTER");same(registered,"symbol_id",actualSymbol);same(registered,"native_name",name);same(registered,"helper_ref",content(site.plan().helper()));same(registered,"service_binding_ref",content(pins.get("service_binding_ref")));same(registered,"selected_route_ref",content(pins.get("selected_recipe_ref")));
        same(contract,"schema","AIC.NativeServiceAdapterTransport/1");same(contract,"state","REGISTERED");same(contract,"private_abi","DP09-PRIVATE-CALL");
        same(contract,"target",target.id);same(contract,"service_binding_ref",content(pins.get("service_binding_ref")));
        same(contract,"source_helper_ref",content(site.plan().helper()));same(contract,"callable_registration_ref",content(registration));
        same(contract,"runtime_profile_ref",content(runtime));same(contract,"immutable_plan_ref",content(plan));
        same(contract,"argument_layout_ref",content(args));same(contract,"result_layout_ref",content(result));
        var argumentLayout=layout(supervisor,args,ids(contract,"argument_value_ids"));var resultLayout=layout(supervisor,result,ids(contract,"result_value_ids"));same(registered,"input_words",Integer.toString(argumentLayout.ids().size()));same(registered,"output_words",Integer.toString(resultLayout.ids().size()));
        supervisor.verifyNativeAdmissionReference(plan);byte[] bytes=supervisor.readNativeAdmissionBytes(plan);ByteBuffer header=buffer(bytes);
        require(bytes.length==160&&header.getInt(0)==1&&header.getInt(4)==160&&
                header.getLong(144)==argumentLayout.frameBytes()&&header.getLong(152)==resultLayout.frameBytes()&&
                hash(bytes,16,reference(registered,"signature_ref"))&&hash(bytes,48,args)&&hash(bytes,80,result)&&hash(bytes,112,reference(contract,"guard_plan_ref")),
                "Actual immutable callback HelperPlan differs");
        long mask=u64(contract.get("live_mask")).longValue();
        require(mask!=0&&placement.context().extent()==112&&placement.plan().extent()==160&&
                placement.arguments().extent()==argumentLayout.frameBytes()&&placement.argumentBitmap().extent()==argumentLayout.bitmapBytes()&&
                placement.result().extent()==resultLayout.frameBytes()&&placement.resultBitmap().extent()==resultLayout.bitmapBytes(),"Actual callback physical frame/bitmap geometry differs");
        return new Bound(site,name,actualSymbol,registration,transport,runtime,bytes,argumentLayout,resultLayout,mask,placement);
    }

    /** Decode only actual initialized private u64 frame words; no unverified descriptor/address dereference. */
    static Invocation capture(Bound expected,long function,long context,long plan,long args,long result,ReadMemory actual)throws IOException{
        Objects.requireNonNull(expected);Placement p=expected.placement;require(function==p.function()&&context==p.context().address()&&plan==p.plan().address()&&args==p.arguments().address()&&result==p.result().address(),"Actual stopped callback register placement differs");
        byte[] bytes=read(actual,p.context());ByteBuffer c=buffer(bytes);
        require(c.getLong(0)==CONTEXT_MAGIC&&c.getLong(8)==(112L<<32|1)&&hash(bytes,16,expected.runtime)&&c.getLong(48)==p.instance()&&
                (c.getLong(56)&expected.liveMask)==expected.liveMask,"Actual stopped callback RuntimeContext differs");
        require(Arrays.equals(read(actual,p.plan()),expected.immutable),"Actual mapped immutable callback HelperPlan changed");
        byte[] a=read(actual,p.arguments()),ab=read(actual,p.argumentBitmap()),r=read(actual,p.result()),rb=read(actual,p.resultBitmap());
        verifyFrame(expected.args,a,ab,p.argumentBitmap(),p.instance(),true);
        verifyFrame(expected.result,r,rb,p.resultBitmap(),p.instance(),false);
        Map<String,Long> actualWords=new LinkedHashMap<>();ByteBuffer words=buffer(a);
        for(int i=0;i<expected.args.ids().size();i++)actualWords.put(expected.args.ids().get(i),words.getLong(64+8*i));
        var invocation=new Invocation(expected,actualWords,r,rb);
        if(Set.of("io.stream.read","io.stream.write").contains(expected.site.service())&&invocation.phase()==R8LinuxStreamServiceIssuer.UNKNOWN){
            exactWords(invocation,R8LinuxStreamServiceIssuer.inputWords(expected.site.service()));
            require(invocation.ticket().signum()>0&&word(invocation,"event")==0&&word(invocation,"tag")==0&&invocation.frame()==0&&invocation.bitmap()==0&&word(invocation,"chunk_offset")==0&&word(invocation,"chunk_bytes")==0&&Long.compareUnsigned(word(invocation,"dispatch_ordinal"),1)<=0&&Long.compareUnsigned(word(invocation,"confirmed"),word(invocation,"length"))<=0,"Actual counted unknown-hold callback coordinates differ");
        }
        if(Set.of("io.stream.seek","io.file.open","io.file.delete","file.identity.observe","io.handle.close","io.stream.flush").contains(expected.site.service())){
            exactWords(invocation,R8LinuxStreamServiceIssuer.inputWords(expected.site.service()));long phase=invocation.phase();
            boolean fileBroker=Set.of("io.file.open","io.file.delete","file.identity.observe").contains(expected.site.service());
            boolean rootedFileReject=Set.of("io.file.open","io.file.delete","file.identity.observe").contains(expected.site.service());long ordinaryLimit=rootedFileReject?R8LinuxStreamServiceIssuer.REJECT:fileBroker?R8LinuxStreamServiceIssuer.START:R8LinuxStreamServiceIssuer.PUBLISH;
            require(phase>=R8LinuxStreamServiceIssuer.RESERVE&&phase<=ordinaryLimit||phase>=R8LinuxStreamServiceIssuer.RELEASE_INTENT&&phase<=R8LinuxStreamServiceIssuer.RETIRE,"Actual controller service callback phase differs");
            if(phase==R8LinuxStreamServiceIssuer.RESERVE||phase==R8LinuxStreamServiceIssuer.DISPATCH||phase==R8LinuxStreamServiceIssuer.START){
                require((phase==R8LinuxStreamServiceIssuer.RESERVE)==(invocation.ticket().signum()==0)&&word(invocation,"event")==0&&word(invocation,"tag")==0&&invocation.frame()==0&&invocation.bitmap()==0,"Actual service reservation or dispatch frame population differs");
            }else if(phase==R8LinuxStreamServiceIssuer.REJECT&&rootedFileReject){
                require(invocation.ticket().signum()>0&&word(invocation,"event")>0&&word(invocation,"tag")>0&&(invocation.frame()==0||invocation.frame()==1)&&invocation.bitmap()==0,"Actual rooted-file semantic rejection coordinates differ");
            }else if(phase>=R8LinuxStreamServiceIssuer.RELEASE_INTENT)require(invocation.ticket().signum()>0&&(phase==R8LinuxStreamServiceIssuer.RELEASE_OBSERVED)==(word(invocation,"event")!=0)&&invocation.frame()==0&&invocation.bitmap()==0,"Actual service role retirement callback differs");
            else require(invocation.ticket().signum()>0&&word(invocation,"event")!=0&&invocation.frame()>0&&invocation.bitmap()>0,"Actual service capture or publication source unavailable");
        }
        return invocation;
    }

    /**
     * Execute one selected controller-owned stream action using its actual protected ticket.
     * The returned kernel observation is deliberately separate from typed result-frame publication.
     */
    static R8LinuxServiceEffects.Result stream(Invocation call,R8GuardSupervisor supervisor,R8NativeServiceEvidenceRegistry registry,
                  R8NativeServiceEffectBackend backend,Ticket ticket,R8EffectBroker.EffectKey effect,long deadline){
        Objects.requireNonNull(call);require(!call.consumed,"Actual callback occurrence already consumed");
        var admission=registry.inspectDispatch(ticket);require(admission.key().site().longValueExact()==call.sourceSite()&&
                admission.serviceBinding().equals(call.bound.site.plan().pinned().get("service_binding_ref"))&&
                effect.serviceId().equals(call.bound.site.service())&&effect.effectId().equals(admission.effectId()),"Actual callback ticket source differs");
        supervisor.verifyControllerNativeProof(admission.actualTicketReservation());Map<String,Object> proof=read(supervisor,admission.actualTicketReservation());
        Map<String,Object> owned=Json.object(proof.get("actual_owned_service_handle"));
        BigInteger id=u64(owned.get("id")),generation=u64(owned.get("generation"));
        var handle=new R8LinuxServiceEffects.HandleKey(id,generation);
        // The argument is a managed descriptor identity. The actual broker
        // handle/generation are independently resolved from its protected payload.
        require(u64(proof.get("actual_handle_descriptor")).equals(unsigned(word(call,"handle")))&&u64(proof.get("actual_effect_token")).equals(unsigned(word(call,"effect"))),"Actual stopped callback descriptor or effect token differs from pre-admitted protected ticket");
        String service=effect.serviceId();
        if("io.stream.seek".equals(service)){
            exactWords(call,R8LinuxStreamServiceIssuer.INPUT);
            require(call.phase()==R8LinuxStreamServiceIssuer.DISPATCH&&admission.key().ticket().equals(call.ticket()),"Actual stopped seek callback dispatch ticket differs");
            long origin=word(call,"origin");require(origin>=0&&origin<=2,"Exact admitted SeekOrigin unavailable");
            call.consumed=true;
            return backend.seek(ticket,effect,handle,word(call,"offset"),R8LinuxServiceEffects.Origin.values()[(int)origin],deadline);
        }
        if("io.stream.flush".equals(service)){
            exactWords(call,R8LinuxStreamServiceIssuer.inputWords(service));require(call.phase()==R8LinuxStreamServiceIssuer.DISPATCH&&admission.key().ticket().equals(call.ticket()),"Actual stopped flush callback dispatch ticket differs");call.consumed=true;return backend.flush(ticket,effect,handle,deadline);
        }
        if("io.handle.close".equals(service)){
            exactWords(call,R8LinuxStreamServiceIssuer.inputWords(service));require(call.phase()==R8LinuxStreamServiceIssuer.DISPATCH&&admission.key().ticket().equals(call.ticket()),"Actual stopped close callback dispatch ticket differs");call.consumed=true;return backend.closeHandle(ticket,effect,handle,deadline);
        }
        throw unavailable("Actual callback stream transition unsupported");
    }

    private static WordLayout layout(R8GuardSupervisor supervisor,Ref ref,List<String> ids){
        Map<String,Object> l=read(supervisor,ref);same(l,"schema","AIC.ValueFrameLayout/1");same(l,"header_bytes","64");same(l,"payload_start","64");
        require(!l.containsKey("private_completion_packet")&&!ids.isEmpty()&&new HashSet<>(ids).size()==ids.size(),"Actual callback word layout unavailable");
        int n=ids.size();long extent=Math.addExact(64,Math.multiplyExact(8L,n));same(l,"total_bytes",Long.toString(extent));same(l,"payload_bytes",Long.toString(extent-64));same(l,"alignment_bytes","8");same(l,"init_bitmap_bytes",Integer.toString(n));
        List<Object> slots=Json.array(l.get("slots"));require(slots.size()==n,"Actual callback word layout population differs");
        for(int i=0;i<n;i++){
            Map<String,Object> slot=Json.object(slots.get(i));String offset=Long.toString(64+8L*i);
            same(slot,"logical_id",ids.get(i));same(slot,"type_id","u64");same(slot,"offset_bytes",offset);same(slot,"size_bytes","8");same(slot,"alignment_bytes","8");
            List<Object> pieces=Json.array(slot.get("pieces"));require(pieces.size()==1,"Actual callback word layout piece differs");
            Map<String,Object> piece=Json.object(pieces.get(0));same(piece,"type_id","u64");same(piece,"offset_bytes",offset);same(piece,"bit_width","64");same(piece,"active_identity",false);same(piece,"activation",List.of());same(piece,"path",List.of());
        }
        return new WordLayout(ref,ids,extent,n);
    }
    private static void verifyFrame(WordLayout l,byte[] frame,byte[] bitmap,Region bitmapRegion,long instance,boolean initialized){
        ByteBuffer b=buffer(frame);require(b.getLong(0)==WORD_FRAME_HEADER&&hash(frame,8,l.ref())&&b.getLong(40)==l.frameBytes()-64&&
                b.getLong(48)==bitmapRegion.address()&&b.getLong(56)==instance&&bitmap.length==l.bitmapBytes(),"Actual stopped callback ValueFrame header or bitmap differs");
        byte expected=initialized?(byte)0xff:0;for(byte actual:bitmap)require(actual==expected,"Actual callback input uninitialized or result already published");
    }
    private static long word(Invocation call,String key){Long value=call.arguments.get(key);require(value!=null,"Actual callback word absent: "+key);return value;}
    private static void exactWords(Invocation call,List<String> ids){require(call.bound.args.ids().equals(ids),"Actual selected callback operand role population differs");}
    private static byte[] read(ReadMemory actual,Region region)throws IOException{byte[] bytes=actual.read(region.address(),Math.toIntExact(region.extent()));require(bytes!=null&&bytes.length==region.extent(),"Actual stopped callback memory read incomplete");return bytes;}
    private static Map<String,Object> read(R8GuardSupervisor supervisor,Ref ref){supervisor.verifyNativeAdmissionReference(ref);return supervisor.readNativeAdmissionContent(ref);}
    private static Ref reference(Map<String,Object> row,String field){ContentRef ref=ContentRef.read(row.get(field));require(ref.present(),"Actual callback reference unavailable: "+field);return new Ref(ref.artifactId(),ref.sha256(),ref.sizeBytes(),ref.mediaType(),ref.location());}
    private static Map<String,Object> content(Ref ref){return ContentRef.present(ref.artifactId(),ref.mediaType(),ref.sizeBytes(),ref.sha256(),ref.location()).wire();}
    private static List<String> ids(Map<String,Object> row,String field){return Json.array(row.get(field)).stream().map(Json::text).toList();}
    private static ByteBuffer buffer(byte[] bytes){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);}
    private static boolean hash(byte[] bytes,int offset,Ref ref){return ref!=null&&Arrays.equals(Arrays.copyOfRange(bytes,offset,offset+32),HexFormat.of().parseHex(ref.sha256()));}
    private static BigInteger unsigned(long value){return new BigInteger(Long.toUnsignedString(value));}
    private static BigInteger u64(Object raw){BigInteger result=new BigInteger(Json.text(raw));require(R8LogicalValue.isU64(result),"Actual native callback u64 unavailable");return result;}
    private static void same(Map<String,Object> row,String field,Object expected){require(Objects.equals(row.get(field),expected),"Actual callback registration differs: "+field);}
    private static void require(boolean accepted,String text){if(!accepted)throw unavailable(text);}
    private static AicException unavailable(String text){return new AicException("E_ENFORCEMENT_UNAVAILABLE",text);}
}
