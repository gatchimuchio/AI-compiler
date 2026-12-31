package aic;

import aic.R8MachineIR.Label;
import aic.R8MachineIR.Reg;
import aic.R8NativeAtomicLowering.Binding;
import aic.R8NativeAtomicLowering.Receipt;
import aic.R8NativeAtomicLowering.WordBits;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Actual managed atomic observations. The owner reserves the backing before entry. */
final class R8NativeAtomicWitness implements R8NativeAtomicLowering.Trace {
    static final String ASSET="DP12_NativeAtomicObservationSupplement.json";
    private static final String DIRECTORY="NativeAtomicObservationDirectory",EVENT="NativeAtomicObservation",LOCATION="AtomicLocationRecord";
    private static final List<Map.Entry<String,String>> LOCATION_FIELDS=List.of(Map.entry("location_id","atomic_location_id"),Map.entry("allocation_id","allocation_id"),Map.entry("allocation_generation","generation"),Map.entry("lower","lower"),Map.entry("type_index","type_index"));
    private static final long MAGIC=ByteBuffer.wrap("AICATO1\0".getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    private static final class Geometry {
        final Map<String,Integer> sizes=new LinkedHashMap<>();final Map<String,Map<String,Long>> offsets=new LinkedHashMap<>();final Map<String,Long> operations,orders;
        Geometry(){var correction=Json.object(R8Product.current().objectAsset(ASSET).get("correction"));
            if(number(correction.get("existing_context_prefix_bytes"))!=112||number(correction.get("existing_memory_directory_table_count"))!=19||number(correction.get("existing_tagged_event_slot_bytes"))!=88)throw invalid("Atomic observation geometry changed adopted native boundary");
            for(Object raw:Json.array(correction.get("records"))){var record=Json.object(raw);String id=Json.text(record.get("id"));int size=Math.toIntExact(number(record.get("stride_bytes")));if(number(record.get("alignment_bytes"))!=8||sizes.putIfAbsent(id,size)!=null)throw invalid("Invalid native atomic record geometry");
                Map<String,Long> fields=new LinkedHashMap<>();long offset=0;for(Object value:Json.array(record.get("fields"))){var f=Json.object(value);if(number(f.get("width_bytes"))!=8||number(f.get("offset_bytes"))!=offset||fields.putIfAbsent(Json.text(f.get("name")),offset)!=null)throw invalid("Invalid native atomic field geometry");offset+=8;}
                if(offset!=size)throw invalid("Incomplete native atomic observation record");offsets.put(id,Map.copyOf(fields));}
            if(!sizes.equals(Map.of(DIRECTORY,112,EVENT,280,"NativeActorClockState",96)))throw invalid("Native atomic/actor clock geometry population differs");operations=codes(correction.get("operation_codes"));orders=codes(correction.get("order_codes"));
            if(operations.size()!=12||orders.size()!=6)throw invalid("Native atomic code population differs");
        }
    }
    private static final class Holder {static final Geometry VALUE=new Geometry();}
    private static long number(Object value){return Long.parseLong(value.toString());}
    private static Map<String,Long> codes(Object raw){Map<String,Long> out=new LinkedHashMap<>();Json.object(raw).forEach((key,value)->out.put(key,number(value)));return Map.copyOf(out);}
    static int stride(String kind){Integer result=Holder.VALUE.sizes.get(kind);if(result==null)throw invalid("Unknown native atomic record kind "+kind);return result;}
    static long offset(String kind,String name){Long result=Holder.VALUE.offsets.getOrDefault(kind,Map.of()).get(name);if(result==null)throw invalid("Unknown native atomic field "+kind+"/"+name);return result;}
    static long operation(String name){Long result=Holder.VALUE.operations.get(name);if(result==null)throw invalid("Unknown native atomic operation "+name);return result;}
    static long order(String name){Long result=Holder.VALUE.orders.get(name);if(result==null)throw invalid("Unknown native atomic order "+name);return result;}
    private static final long PREPARED=1,STARTED=2,KNOWN=3,UNKNOWN=4,NOT_STARTED=5;
    record Reservation(Reg directory,Reg eventRow,Reg eventId,Reg reservation,Reg sourceSite,Reg actorGeneration,Reg semanticSequence,Reg stepOrdinal,Reg charge,Reg actorPrior,Reg clockTick,R8NativeClockLowering.Storage clock){
        Reservation{Objects.requireNonNull(directory);Objects.requireNonNull(eventRow);Objects.requireNonNull(eventId);Objects.requireNonNull(reservation);Objects.requireNonNull(sourceSite);Objects.requireNonNull(actorGeneration);Objects.requireNonNull(semanticSequence);Objects.requireNonNull(stepOrdinal);Objects.requireNonNull(charge);Objects.requireNonNull(actorPrior);Objects.requireNonNull(clockTick);Objects.requireNonNull(clock);}
    }
    private record Directory(Reg root,Reg base,Reg used,Reg capacity,Reg extent){}
    private record Prepared(Reservation reservation,R8NativeClockLowering.Prepared clock,boolean sc,R8NativeFenceToken.Prepared token) implements R8NativeAtomicLowering.PreparedObservation{
        Prepared(Reservation reservation,R8NativeClockLowering.Prepared clock,boolean sc){this(reservation,clock,sc,null);}
    }
    private final Reservation reserved;
    private R8NativeFenceToken fenceToken;
    R8NativeAtomicWitness(Reservation reserved){this.reserved=Objects.requireNonNull(reserved);}
    Reservation reservation(){return reserved;}
    void bindFenceToken(R8NativeFenceToken actual){if(fenceToken!=null)throw invalid("Managed fence token already bound");fenceToken=Objects.requireNonNull(actual);}
    private static Reg read(R8WordBuilder b,Reg record,String kind,String field){return loadWord(b,record,offset(kind,field));}
    private static void write(R8WordBuilder b,Reg record,String kind,String field,Reg value){b.storeWord(record,offset(kind,field),value);}
    private static void expected(R8WordBuilder b,Reg record,String kind,String field,long value,Label failed){constant(b,read(b,record,kind,field),value,failed);}
    private Directory directory(R8WordBuilder b,Binding binding,Label failed){return directory(b,binding.context(),binding.gate(),reserved.directory(),failed);}
    private static Directory directory(R8WordBuilder b,R8NativeGuardLowering.NativeContext context,Reg gate,Reg root,Label failed){
        pointer(b,root,8,failed);expected(b,root,DIRECTORY,"magic",MAGIC,failed);expected(b,root,DIRECTORY,"version",1,failed);expected(b,root,DIRECTORY,"header_bytes",stride(DIRECTORY),failed);
        Reg ledger=ledger(b,context,failed);equal(b,read(b,root,DIRECTORY,"runtime_instance"),loadWord(b,context.context(),48),failed);
        for(String name:List.of("run_ledger_identity","ledger_generation","authority_id"))equal(b,read(b,root,DIRECTORY,name),field(b,ledger,"LedgerDirectoryPrefix",name),failed);
        equal(b,read(b,root,DIRECTORY,"managed_gate"),gate,failed);Reg base=read(b,root,DIRECTORY,"base"),used=read(b,root,DIRECTORY,"used_count"),capacity=read(b,root,DIRECTORY,"capacity_count"),extent=read(b,root,DIRECTORY,"backing_extent");
        pointer(b,base,8,failed);nonzero(b,capacity,failed);nonzero(b,read(b,root,DIRECTORY,"charge_id"),failed);atMost(b,used,capacity,failed);equal(b,extent,checkedMultiply(b,capacity,stride(EVENT),failed),failed);checkedAdd(b,base,extent,failed);
        return new Directory(root,base,used,capacity,extent);
    }
    private static Reg row(R8WordBuilder b,Directory d,Reg index,Label failed){require(b,ult(b,index,d.used()),failed);Reg offset=checkedMultiply(b,index,stride(EVENT),failed);atMost(b,b.literal(stride(EVENT)),checkedSubtract(b,d.extent(),offset,failed),failed);return checkedAdd(b,d.base(),offset,failed);}
    private static Reg lookup(R8WordBuilder b,Directory d,Reg id,Label failed){
        nonzero(b,id,failed);Reg low=b.fresh("atomic-event-lower"),high=b.fresh("atomic-event-upper");b.literal(low,0);b.move(high,d.used());
        Label loop=b.label("atomic-event-search"),upper=b.label("atomic-event-upper"),done=b.label("atomic-event-found");b.mark(loop);b.branchZero(ult(b,low,high),done);Reg mid=add(b,low,binary(b,"LSHR",sub(b,high,low),b.literal(1)));Reg found=row(b,d,mid,failed);
        b.branchZero(ult(b,read(b,found,EVENT,"event_id"),id),upper);b.move(low,add(b,mid,b.literal(1)));b.jump(loop);b.mark(upper);b.move(high,mid);b.jump(loop);b.mark(done);Reg actual=row(b,d,low,failed);equal(b,read(b,actual,EVENT,"event_id"),id,failed);return actual;
    }
    private Reg own(R8WordBuilder b,Binding binding,Directory directory,String opcode,Label invalid){return own(b,binding,directory,opcode,1,invalid);}
    private Reg own(R8WordBuilder b,Binding binding,Directory directory,String opcode,long carrierMode,Label invalid){
        Reg current=lookup(b,directory,reserved.eventId(),invalid);equal(b,current,reserved.eventRow(),invalid);expected(b,current,EVENT,"state",PREPARED,invalid);
        equal(b,read(b,current,EVENT,"runtime_instance"),read(b,directory.root(),DIRECTORY,"runtime_instance"),invalid);equal(b,read(b,current,EVENT,"ledger_generation"),read(b,directory.root(),DIRECTORY,"ledger_generation"),invalid);
        for(var item:List.of(Map.entry("semantic_site",reserved.sourceSite()),Map.entry("actor_id",binding.actor()),Map.entry("actor_generation",reserved.actorGeneration()),Map.entry("semantic_sequence",reserved.semanticSequence()),Map.entry("step_ordinal",reserved.stepOrdinal()),Map.entry("charge_id",reserved.charge()),Map.entry("reservation_id",reserved.reservation()))){
            nonzero(b,item.getValue(),invalid);equal(b,read(b,current,EVENT,item.getKey()),item.getValue(),invalid);
        }
        expected(b,current,EVENT,"operation_code",operation(opcode),invalid);expected(b,current,EVENT,"carrier_mode",carrierMode,invalid);return current;
    }
    record InitialObservation(R8NativeAtomicWitness witness,Prepared prepared,Reg eventId){}
    /** A previously reserved location initialization row, bound to the original admitted occurrence and actual read bits. */
    static InitialObservation prepareInitial(R8WordBuilder b,Binding binding,Reservation reservation,Reg locationId,Reg allocationId,
                                            Reg allocationGeneration,Reg lower,WordBits initial,long carrierMode,Label unresolved){
        if(carrierMode!=1&&carrierMode!=2||initial.width()!=binding.width())throw invalid("Exact managed or admitted tagged initialization carrier required");
        R8NativeAtomicWitness witness=new R8NativeAtomicWitness(reservation);Directory directory=witness.directory(b,binding,unresolved);
        Reg row=witness.own(b,binding,directory,"INITIALIZE",carrierMode,unresolved),zero=b.literal(0);
        nonzero(b,locationId,unresolved);nonzero(b,allocationId,unresolved);nonzero(b,allocationGeneration,unresolved);
        equal(b,reservation.clock().eventId(),reservation.eventId(),unresolved);equal(b,reservation.clock().priorEvent(),reservation.actorPrior(),unresolved);
        Reg memory=R8NativeGuardLowering.directory(b,binding.context(),unresolved);
        var clock=R8NativeClockLowering.prepare(b,memory,reservation.clock(),binding.actor(),reservation.actorGeneration(),reservation.clockTick(),List.of(),unresolved);
        write(b,row,EVENT,"order_code",b.literal(order("NONE")));write(b,row,EVENT,"location_id",locationId);write(b,row,EVENT,"allocation_id",allocationId);
        write(b,row,EVENT,"allocation_generation",allocationGeneration);write(b,row,EVENT,"lower",lower);write(b,row,EVENT,"width_bits",b.literal(initial.width()));
        write(b,row,EVENT,"type_index",binding.pointeeTypeIndex());write(b,row,EVENT,"write_present",b.literal(1));
        write(b,row,EVENT,"write_low",initial.low());write(b,row,EVENT,"write_high",initial.high()==null?zero:initial.high());
        for(String name:List.of("read_present","read_low","read_high","cas_result","rf_id","mo_id","sc_predecessor","observed_tag","published_tag"))write(b,row,EVENT,name,zero);
        write(b,row,EVENT,"actor_prior",reservation.actorPrior());write(b,row,EVENT,"clock_id",clock.clockId());
        write(b,row,EVENT,"tag_observed",b.literal(carrierMode==2?1:0));
        // The actor clock is still unchanged; the independently charged private row is retained if later publication is refused.
        return new InitialObservation(witness,new Prepared(reservation,clock,false),reservation.eventId());
    }
    static void commitInitial(R8WordBuilder b,InitialObservation actual){actual.witness().commit(b,actual.prepared());}
    /** Authenticate the exact final modification used to retire a live location. Raw bits or event ID order alone are insufficient. */
    static void verifyFinal(R8WordBuilder b,R8NativeGuardLowering.NativeContext context,Reg memory,Reg gate,Reg observationDirectory,
                            Reg location,Reg finalEvent,Reg widthBits,Reg rawLow,Reg rawHigh,Reg releaseClock,Reg carrierMode,Label missingHb,Label invalid){
        Directory actual=directory(b,context,gate,observationDirectory,invalid);Reg event=lookup(b,actual,finalEvent,invalid);
        expected(b,event,EVENT,"state",KNOWN,invalid);expected(b,event,EVENT,"write_present",1,invalid);
        for(var entry:LOCATION_FIELDS)equal(b,read(b,event,EVENT,entry.getKey()),field(b,location,LOCATION,entry.getValue()),invalid);
        equal(b,read(b,event,EVENT,"width_bits"),widthBits,invalid);equal(b,read(b,event,EVENT,"write_low"),rawLow,invalid);
        equal(b,read(b,event,EVENT,"write_high"),rawHigh,invalid);equal(b,read(b,event,EVENT,"carrier_mode"),carrierMode,invalid);
        Reg clock=read(b,event,EVENT,"clock_id");nonzero(b,clock,invalid);clockBefore(b,memory,clock,releaseClock,missingHb,invalid);
    }
    @Override public Receipt reserve(R8WordBuilder b,Binding binding,String opcode,Label rejected,Label invalid){
        // The runtime has already actually reserved and charged this exclusive observation row.
        nonzero(b,reserved.reservation(),rejected);Directory d=directory(b,binding,invalid);own(b,binding,d,opcode,invalid);return new Receipt(reserved.eventId(),reserved.reservation(),reserved.sourceSite());
    }
    private static void locationMatches(R8WordBuilder b,Reg event,Reg location,int width,Label failed){
        expected(b,event,EVENT,"state",KNOWN,failed);expected(b,event,EVENT,"write_present",1,failed);
        for(var entry:LOCATION_FIELDS)
            equal(b,read(b,event,EVENT,entry.getKey()),field(b,location,LOCATION,entry.getValue()),failed);
        expected(b,event,EVENT,"width_bits",width,failed);
    }
    @Override public void initialized(R8WordBuilder b,Binding binding,Reg location,Reg predecessor,WordBits old,Receipt receipt,Label invalid){
        Directory d=directory(b,binding,invalid);Reg prior=lookup(b,d,predecessor,invalid);locationMatches(b,prior,location,binding.width(),invalid);
        if(old!=null){equal(b,read(b,prior,EVENT,"write_low"),old.low(),invalid);if(old.high()!=null)equal(b,read(b,prior,EVENT,"write_high"),old.high(),invalid);else expected(b,prior,EVENT,"write_high",0,invalid);}
    }
    private static boolean acquires(String ordering){return List.of("ACQUIRE","ACQ_REL","SEQ_CST").contains(ordering);}
    private static Reg releases(R8WordBuilder b,Reg order){return binary(b,"OR",eq(b,order,b.literal(order("RELEASE"))),binary(b,"OR",eq(b,order,b.literal(order("ACQ_REL"))),eq(b,order,b.literal(order("SEQ_CST")))));}
    private static Reg isRmw(R8WordBuilder b,Reg opcode){Reg result=b.literal(0);for(String op:List.of("atomic.exchange","atomic.cas.strong","atomic.cas.weak","atomic.fetch_add","atomic.fetch_sub","atomic.fetch_and","atomic.fetch_or","atomic.fetch_xor"))result=binary(b,"OR",result,eq(b,opcode,b.literal(operation(op))));return result;}
    private static void mergeReleaseFences(R8WordBuilder b,Directory d,Reg candidate,java.util.function.Consumer<Reg> merge,Label failed){
        Reg index=b.fresh("release-fence-index");b.literal(index,0);Label scan=b.label("release-fence-scan"),next=b.label("release-fence-next"),done=b.label("release-fence-done");b.mark(scan);b.branchZero(ult(b,index,d.used()),done);Reg event=row(b,d,index,failed);
        b.branchZero(eq(b,read(b,event,EVENT,"state"),b.literal(KNOWN)),next);b.branchZero(eq(b,read(b,event,EVENT,"operation_code"),b.literal(operation("atomic.fence"))),next);
        b.branchZero(and(b,eq(b,read(b,event,EVENT,"actor_id"),read(b,candidate,EVENT,"actor_id")),eq(b,read(b,event,EVENT,"actor_generation"),read(b,candidate,EVENT,"actor_generation"))),next);
        b.branchZero(ult(b,read(b,event,EVENT,"semantic_sequence"),read(b,candidate,EVENT,"semantic_sequence")),next);b.branchZero(releases(b,read(b,event,EVENT,"order_code")),next);Reg clock=read(b,event,EVENT,"clock_id");nonzero(b,clock,failed);merge.accept(clock);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private static void mergeReleaseSequence(R8WordBuilder b,Directory d,Reg rf,java.util.function.Consumer<Reg> merge,Label failed){
        Reg first=lookup(b,d,rf,failed),id=b.fresh("release-modification"),visits=b.fresh("release-modification-count");b.move(id,rf);b.literal(visits,0);
        Label loop=b.label("release-sequence-scan"),fences=b.label("release-sequence-fences"),done=b.label("release-sequence-done");b.mark(loop);require(b,ult(b,visits,d.used()),failed);Reg candidate=lookup(b,d,id,failed);expected(b,candidate,EVENT,"state",KNOWN,failed);expected(b,candidate,EVENT,"write_present",1,failed);
        for(String field:List.of("location_id","allocation_id","allocation_generation","lower","width_bits","type_index"))equal(b,read(b,candidate,EVENT,field),read(b,first,EVENT,field),failed);
        b.branchZero(releases(b,read(b,candidate,EVENT,"order_code")),fences);Reg clock=read(b,candidate,EVENT,"clock_id");nonzero(b,clock,failed);merge.accept(clock);b.mark(fences);mergeReleaseFences(b,d,candidate,merge,failed);
        b.branchZero(isRmw(b,read(b,candidate,EVENT,"operation_code")),done);Reg predecessor=read(b,candidate,EVENT,"mo_id");nonzero(b,predecessor,failed);constant(b,eq(b,id,predecessor),0,failed);b.move(id,predecessor);b.move(visits,add(b,visits,b.literal(1)));b.jump(loop);b.mark(done);
    }
    private void mergeFenceSources(R8WordBuilder b,Binding binding,Directory d,java.util.function.Consumer<Reg> merge,Label failed){
        Reg index=b.fresh("acquire-fence-index");b.literal(index,0);Label scan=b.label("acquire-fence-scan"),next=b.label("acquire-fence-next"),done=b.label("acquire-fence-done");b.mark(scan);b.branchZero(ult(b,index,d.used()),done);Reg event=row(b,d,index,failed);
        b.branchZero(eq(b,read(b,event,EVENT,"state"),b.literal(KNOWN)),next);b.branchZero(and(b,eq(b,read(b,event,EVENT,"actor_id"),binding.actor()),eq(b,read(b,event,EVENT,"actor_generation"),reserved.actorGeneration())),next);
        b.branchZero(ult(b,read(b,event,EVENT,"semantic_sequence"),reserved.semanticSequence()),next);b.branchZero(read(b,event,EVENT,"read_present"),next);Reg rf=read(b,event,EVENT,"rf_id");nonzero(b,rf,failed);mergeReleaseSequence(b,d,rf,merge,failed);
        b.mark(next);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(done);
    }
    private Prepared stage(R8WordBuilder b,Binding binding,String opcode,Reg location,Reg predecessor,WordBits old,WordBits replacement,boolean modified,Reg success,String effectiveOrder,Label unresolved){
        Directory d=directory(b,binding,unresolved);Reg current=own(b,binding,d,opcode,unresolved);boolean fence=opcode.equals("atomic.fence"),sc=effectiveOrder.equals("SEQ_CST");Reg zero=b.literal(0);
        Reg rf=old==null?zero:predecessor,mo=modified?predecessor:zero,previousSc=sc?read(b,d.root(),DIRECTORY,"last_managed_sc"):zero;
        if(sc){Label initial=b.label("first-managed-sc");b.branchZero(previousSc,initial);Reg prior=lookup(b,d,previousSc,unresolved);expected(b,prior,EVENT,"state",KNOWN,unresolved);expected(b,prior,EVENT,"order_code",order("SEQ_CST"),unresolved);b.mark(initial);}
        equal(b,reserved.clock().eventId(),reserved.eventId(),unresolved);equal(b,reserved.clock().priorEvent(),reserved.actorPrior(),unresolved);
        Reg memory=R8NativeGuardLowering.directory(b,binding.context(),unresolved);var clock=R8NativeClockLowering.prepare(b,memory,reserved.clock(),binding.actor(),reserved.actorGeneration(),reserved.clockTick(),merge->{if(acquires(effectiveOrder)){if(fence)mergeFenceSources(b,binding,d,merge,unresolved);else if(old!=null)mergeReleaseSequence(b,d,rf,merge,unresolved);}},unresolved);
        write(b,current,EVENT,"order_code",b.literal(order(effectiveOrder)));for(var entry:LOCATION_FIELDS)write(b,current,EVENT,entry.getKey(),fence?zero:field(b,location,LOCATION,entry.getValue()));
        write(b,current,EVENT,"width_bits",fence?zero:b.literal(binding.width()));write(b,current,EVENT,"read_present",b.literal(old==null?0:1));write(b,current,EVENT,"write_present",b.literal(modified?1:0));write(b,current,EVENT,"read_low",old==null?zero:old.low());write(b,current,EVENT,"read_high",old==null||old.high()==null?zero:old.high());
        write(b,current,EVENT,"write_low",replacement==null?zero:replacement.low());write(b,current,EVENT,"write_high",replacement==null||replacement.high()==null?zero:replacement.high());write(b,current,EVENT,"cas_result",opcode.startsWith("atomic.cas.")?add(b,success,b.literal(1)):zero);
        write(b,current,EVENT,"rf_id",rf);write(b,current,EVENT,"mo_id",mo);write(b,current,EVENT,"sc_predecessor",previousSc);write(b,current,EVENT,"actor_prior",reserved.actorPrior());write(b,current,EVENT,"clock_id",clock.clockId());
        for(String name:List.of("observed_tag","published_tag","tag_observed"))write(b,current,EVENT,name,zero);
        write(b,current,EVENT,"state",b.literal(STARTED));return new Prepared(reserved,clock,sc);
    }
    @Override public R8NativeAtomicLowering.PreparedObservation prepare(R8WordBuilder b,Binding binding,String opcode,Reg location,Reg predecessor,WordBits old,WordBits replacement,boolean modified,Reg success,String effectiveOrder,Receipt receipt,Label unresolved){return stage(b,binding,opcode,location,predecessor,old,replacement,modified,success,effectiveOrder,unresolved);}
    @Override public R8NativeAtomicLowering.PreparedObservation prepareFence(R8WordBuilder b,Binding binding,Receipt receipt,Label unresolved){
        if(fenceToken==null)throw invalid("Actual managed fence token custody unavailable");
        var original=fenceToken.inspect(b,unresolved);
        Prepared observed=stage(b,binding,"atomic.fence",null,null,null,null,false,null,binding.order(),unresolved);
        // Clock preparation may insert protected slices. Stage the token from that actual current directory.
        var token=fenceToken.begin(b,original,receipt,unresolved);
        return new Prepared(observed.reservation(),observed.clock(),observed.sc(),token);
    }
    @Override public void commit(R8WordBuilder b,R8NativeAtomicLowering.PreparedObservation observation){
        if(!(observation instanceof Prepared prepared)||prepared.reservation()!=reserved)throw invalid("Atomic observation belongs to another reservation");
        R8NativeClockLowering.commit(b,prepared.clock());if(prepared.token()!=null)R8NativeFenceToken.commit(b,prepared.token());if(prepared.sc())write(b,reserved.directory(),DIRECTORY,"last_managed_sc",reserved.eventId());physicalFence(b);write(b,reserved.eventRow(),EVENT,"state",b.literal(KNOWN));
    }
    @Override public void notStarted(R8WordBuilder b,Binding binding,Receipt receipt){write(b,reserved.eventRow(),EVENT,"state",b.literal(NOT_STARTED));}
    @Override public void unknown(R8WordBuilder b,Binding binding,Receipt receipt){write(b,reserved.eventRow(),EVENT,"state",b.literal(UNKNOWN));}
}
