package aic;

import aic.R8GuardChannel.Ref;
import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeServiceTerminalRegistry.Provider;
import aic.R8NativeServiceTerminalRegistry.RuntimeProvider;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static aic.R8NativeGuardLowering.*;

/** Linux provider-specific immutable installation lookup. The adopted AICSTE2
 * directory and table layouts remain unchanged. No expected provider identity
 * is taken from a candidate mutable terminal provider row. */
final class R8LinuxServiceRuntimeRoot {
    private R8LinuxServiceRuntimeRoot(){}
    static final long DIRECTORY_BYTES=160;
    enum Role { DIRECTORY,PROVIDER_TABLE,INDEX,PROVIDER_ROOT,TICKET_TABLE,RECEIPT_TABLE,
        ADAPTER_ARGUMENTS,ADAPTER_ARGUMENT_BITMAP,ADAPTER_RESULT,ADAPTER_RESULT_BITMAP,
        CONTROL_FRAME,CONTROL_BITMAP,EVIDENCE_FRAME,EVIDENCE_BITMAP,CAPTURE_FRAME,CAPTURE_BITMAP,CARRIER_FRAME,CARRIER_BITMAP,PARTIAL_CARRIER_FRAME,PARTIAL_CARRIER_BITMAP,COUNTED_CELL_SCRATCH }
    private static final int REGION_WORDS=13,REGION_BYTES=REGION_WORDS*8;
    private static final long MAGIC=ByteBuffer.wrap("AICLSP1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    static final List<String> IMMUTABLE_FIELDS=List.of("service_binding_identity","selected_recipe_identity","helper_signature_identity","guard_binding_identity","target_profile_identity","runtime_profile_identity","provider_artifact_identity","registration_receipt_id","adopted_count_unit_identity","typed_projection_registry_identity","typed_projection_registry_generation","endpoint_registry_identity");
    static final List<String> PINS=List.of("installation_ref","service_binding_ref","selected_recipe_ref","helper_signature_ref","guard_binding_ref","target_profile_ref","runtime_profile_ref","provider_artifact_ref","adopted_count_unit_ref","typed_projection_registry_ref","endpoint_registry_ref");
    private static final List<Role> HEADER_REGIONS=List.of(Role.DIRECTORY,Role.PROVIDER_TABLE,Role.INDEX);
    private static final List<Role> SITE_REGIONS=List.of(Role.PROVIDER_ROOT,Role.TICKET_TABLE,Role.RECEIPT_TABLE,Role.ADAPTER_ARGUMENTS,Role.ADAPTER_ARGUMENT_BITMAP,Role.ADAPTER_RESULT,Role.ADAPTER_RESULT_BITMAP,
            Role.CONTROL_FRAME,Role.CONTROL_BITMAP,Role.EVIDENCE_FRAME,Role.EVIDENCE_BITMAP,Role.CAPTURE_FRAME,Role.CAPTURE_BITMAP,Role.CARRIER_FRAME,Role.CARRIER_BITMAP,Role.PARTIAL_CARRIER_FRAME,Role.PARTIAL_CARRIER_BITMAP,Role.COUNTED_CELL_SCRATCH);
    static final int HEADER_BYTES=16*8+HEADER_REGIONS.size()*REGION_BYTES;
    static final int ROW_BYTES=27*8+PINS.size()*32+SITE_REGIONS.size()*REGION_BYTES;
    record Backing(Region region,BigInteger registeredBase,long receipt,long owner,long scope,long scopeIdentity,long lifetime,long contract,
                   long allocation,long generation,long exclusiveReservation,Ref dynamicAdmission){
        Backing(Region region,BigInteger registeredBase,long receipt,long owner,long scope,long scopeIdentity,long lifetime,long contract){
            this(region,registeredBase,receipt,owner,scope,scopeIdentity,lifetime,contract,region.allocation().allocation(),region.allocation().generation(),0,null);
        }
        Backing{Objects.requireNonNull(region);require(registeredBase.compareTo(region.allocation().base())>=0&&registeredBase.compareTo(region.address())<=0,"Actual Linux service backing base differs");for(long id:new long[]{receipt,owner,scope,scopeIdentity,lifetime,contract})require(id>0,"Actual Linux service backing identity unavailable");}
        void put(ByteBuffer bytes){bytes.putLong(receipt).putLong(allocation).putLong(generation).putLong(region.address().longValueExact()).putLong(region.address().subtract(registeredBase).longValueExact()).putLong(region.bytes()).putLong(region.charge()).putLong(owner).putLong(scope).putLong(scopeIdentity).putLong(lifetime).putLong(3).putLong(contract);}
        Map<String,Object> wire(){return Json.obj("backing_receipt_id",Long.toString(receipt),"allocation_ref",region.allocation().receipt().wire(),"logical_allocation_id",Long.toString(allocation),"logical_generation",Long.toString(generation),"address",region.address().toString(),"extent",Long.toString(region.bytes()),"owner",Long.toString(owner),"scope",Long.toString(scope),"scope_identity",Long.toString(scopeIdentity),"lifetime",Long.toString(lifetime),"region_contract",Long.toString(contract),"exclusive_reservation",Long.toString(exclusiveReservation),"actual_dynamic_admission_ref",dynamicAdmission==null?null:dynamicAdmission.wire());}
    }
    record Table(long identity,long generation,int capacity){Table{require(identity>0&&generation>0&&capacity>0,"Actual Linux service table identity or capacity unavailable");}}
    record Site(R8NativeStartupSources.ServiceSite source,long registration,long generation,long countUnit,Map<String,Long> immutable,
                long errorProjection,long normalProjection,long partialProjection,long normalLayout,long partialLayout,
                Table tickets,Table receipts,Map<Role,Backing> regions){
        Site{immutable=Map.copyOf(immutable);regions=Map.copyOf(regions);require(registration>0&&generation>0&&errorProjection>0&&immutable.keySet().equals(Set.copyOf(IMMUTABLE_FIELDS))&&regions.keySet().containsAll(List.of(Role.PROVIDER_ROOT,Role.TICKET_TABLE,Role.RECEIPT_TABLE)),"Actual Linux immutable service installation population differs");}
        void put(ByteBuffer bytes){int at=bytes.position();bytes.putLong(source.numericId()).putLong(registration).putLong(generation).putLong(countUnit);for(String name:IMMUTABLE_FIELDS)bytes.putLong(immutable.get(name));bytes.putLong(errorProjection).putLong(normalProjection).putLong(partialProjection).putLong(normalLayout).putLong(partialLayout);bytes.putLong(tickets.identity()).putLong(tickets.generation()).putLong(tickets.capacity()).putLong(receipts.identity()).putLong(receipts.generation()).putLong(receipts.capacity());
            for(String name:PINS){Ref ref=name.equals("installation_ref")?source.plan().installation():source.plan().pinned().get(name);bytes.put(ref==null?new byte[32]:HexFormat.of().parseHex(ref.sha256()));}
            for(Role role:SITE_REGIONS){Backing backing=regions.get(role);if(backing!=null)backing.put(bytes);else bytes.put(new byte[REGION_BYTES]);}require(bytes.position()-at==ROW_BYTES,"Actual Linux installed service row extent differs");}
    }
    static long bytes(int sites){return Math.addExact(HEADER_BYTES,Math.multiplyExact((long)sites,ROW_BYTES));}
    static byte[] image(R8ProtectedNativeManagedPlan.Binding binding,long scope,long directoryId,long directoryGeneration,long publication,
                        Table providers,Map<Role,Backing> header,List<Site> sites){
        ByteBuffer out=ByteBuffer.allocate(Math.toIntExact(bytes(sites.size()))).order(ByteOrder.LITTLE_ENDIAN);var run=binding.runtime();
        require(header.keySet().equals(Set.copyOf(HEADER_REGIONS))&&providers.capacity()>=sites.size(),"Actual service installation index header differs");
        out.putLong(MAGIC).putLong(1).putLong(HEADER_BYTES).putLong(sites.size()).putLong(run.runtimeInstance()).putLong(run.ledgerId()).putLong(run.generation()).putLong(run.authorityId()).putLong(scope).putLong(out.capacity()).putLong(directoryId).putLong(directoryGeneration).putLong(publication).putLong(providers.identity()).putLong(providers.generation()).putLong(providers.capacity());
        for(Role role:HEADER_REGIONS)header.get(role).put(out);long previous=0;
        for(Site site:sites){require(site.source().numericId()>previous,"Actual Linux service installation source ordering differs");site.put(out);previous=site.source().numericId();}
        require(out.remaining()==0,"Actual Linux service installation index bytes differ");return out.array();
    }

    /** Native use requires the MemoryDirectory gate already held. The row is
     * bounded by the independently admitted installation-index backing first. */
    static View lookup(R8WordBuilder b,Root root,Provider pinned,Reg sourceSite,long maximumSites,Label bad){
        Reg header=checkedAdd(b,root.services(),b.literal(DIRECTORY_BYTES),bad);b.pointer(header,"HEAP");constant(b,loadWord(b,header,0),MAGIC,bad);constant(b,loadWord(b,header,8),1,bad);constant(b,loadWord(b,header,16),HEADER_BYTES,bad);
        Reg count=loadWord(b,header,24);nonzero(b,count,bad);atMost(b,count,b.literal(maximumSites),bad);
        equal(b,loadWord(b,header,32),root.instance(),bad);equal(b,loadWord(b,header,40),root.run(),bad);equal(b,loadWord(b,header,48),root.generation(),bad);equal(b,loadWord(b,header,56),root.authority(),bad);equal(b,loadWord(b,header,64),root.processScope(),bad);
        Reg extent=checkedAdd(b,b.literal(HEADER_BYTES),checkedMultiply(b,count,ROW_BYTES,bad),bad);equal(b,loadWord(b,header,72),extent,bad);var index=decodeRegion(b,header,offset(Role.INDEX));equal(b,index.address(),header,bad);R8NativeServiceTerminalRegistry.verifyAdmittedRegionLocked(b,root,index,extent,8,bad);
        Reg start=checkedAdd(b,header,b.literal(HEADER_BYTES),bad),cursor=b.fresh(),found=b.fresh();b.literal(cursor,0);b.literal(found,0);Label loop=b.label("installed-service-index"),next=b.label("installed-service-index-next"),done=b.label("installed-service-index-done");
        b.mark(loop);b.branchZero(ult(b,cursor,count),done);Reg row=checkedAdd(b,start,checkedMultiply(b,cursor,ROW_BYTES,bad),bad);b.pointer(row,"HEAP");b.branchZero(eq(b,sourceSite,loadWord(b,row,0)),next);constant(b,found,0,bad);b.move(found,row);b.mark(next);b.move(cursor,checkedAdd(b,cursor,b.literal(1),bad));b.jump(loop);b.mark(done);pointer(b,found,8,bad);b.pointer(found,"HEAP");
        for(int pin=0;pin<PINS.size();pin++){
            String name=PINS.get(pin);var ref=name.equals("installation_ref")?pinned.installation():pinned.registryRefs().get(name);ByteBuffer digest=ByteBuffer.wrap(ref.present()?HexFormat.of().parseHex(ref.sha256()):new byte[32]).order(ByteOrder.LITTLE_ENDIAN);
            for(int word=0;word<4;word++)constant(b,loadWord(b,found,27L*8+pin*32L+word*8L),digest.getLong(),bad);
        }
        return new View(b,header,found);
    }
    private static int offset(Role role){int header=HEADER_REGIONS.indexOf(role);if(header>=0)return 16*8+header*REGION_BYTES;int site=SITE_REGIONS.indexOf(role);require(site>=0,"Actual Linux installed service role differs");return 27*8+PINS.size()*32+site*REGION_BYTES;}
    private static R8NativeServiceTerminalRegistry.Region decodeRegion(R8WordBuilder b,Reg base,long offset){Reg[] w=new Reg[REGION_WORDS];for(int i=0;i<w.length;i++)w[i]=loadWord(b,base,offset+i*8L);return new R8NativeServiceTerminalRegistry.Region(w[0],w[1],w[2],w[3],w[4],w[5],w[6],w[7],w[8],w[9],w[10],w[11],w[12],"HEAP","THREAD");}
    record View(R8WordBuilder builder,Reg header,Reg row){
        Reg directoryIdentity(){return loadWord(builder,header,80);}
        Reg directoryGeneration(){return loadWord(builder,header,88);}
        Reg publication(){return loadWord(builder,header,96);}
        Reg providerTableIdentity(){return loadWord(builder,header,104);}
        Reg providerTableGeneration(){return loadWord(builder,header,112);}
        Reg providerCapacity(){return loadWord(builder,header,120);}
        Reg ticketTableIdentity(){return loadWord(builder,row,168);}
        Reg ticketTableGeneration(){return loadWord(builder,row,176);}
        Reg ticketCapacity(){return loadWord(builder,row,184);}
        Reg receiptTableIdentity(){return loadWord(builder,row,192);}
        Reg receiptTableGeneration(){return loadWord(builder,row,200);}
        Reg receiptCapacity(){return loadWord(builder,row,208);}
        RuntimeProvider provider(){Map<String,Reg> immutable=new LinkedHashMap<>();for(int i=0;i<IMMUTABLE_FIELDS.size();i++)immutable.put(IMMUTABLE_FIELDS.get(i),loadWord(builder,row,32+8L*i));return new RuntimeProvider(loadWord(builder,row,8),loadWord(builder,row,16),immutable,loadWord(builder,row,128),loadWord(builder,row,136),loadWord(builder,row,144),loadWord(builder,row,152),loadWord(builder,row,160));}
        R8NativeServiceTerminalRegistry.Region region(Role role){return decodeRegion(builder,HEADER_REGIONS.contains(role)?header:row,offset(role));}
        private R8NativeFrameAdmission.Region frame(Role role){var r=region(role);return new R8NativeFrameAdmission.Region("HEAP","THREAD",r.address(),r.allocation(),r.generation(),r.scope(),r.scopeIdentity(),r.lifetime(),r.charge(),r.regionContract(),r.receipt());}
        R8NativeFrameAdmission.Frames adapterFrames(long argumentBitmapBytes,long resultBitmapBytes){return new R8NativeFrameAdmission.Frames(frame(Role.ADAPTER_ARGUMENTS),argumentBitmapBytes==0?null:frame(Role.ADAPTER_ARGUMENT_BITMAP),frame(Role.ADAPTER_RESULT),resultBitmapBytes==0?null:frame(Role.ADAPTER_RESULT_BITMAP));}
    }
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
