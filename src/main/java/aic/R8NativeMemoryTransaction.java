package aic;

import aic.R8MachineIR.Reg;
import aic.R8MachineIR.Label;
import aic.R8NativeGuardLowering.Access;
import aic.R8NativeGuardLowering.Reference;
import aic.R8NativeGuardLowering.Table;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import static aic.R8NativeGuardLowering.*;

/** Preflighted private native mutation mechanics shared by generated DP08/DP11 transitions. */
final class R8NativeMemoryTransaction {
    /** An actual table or fixed payload selected and checked before staging; expected values bind the original generation. */
    record RecordEdit(Reg address,String record,Map<String,Reg> expected,Map<String,Reg> replacement){
        RecordEdit{
            Objects.requireNonNull(address);Objects.requireNonNull(record);expected=Map.copyOf(expected);replacement=Map.copyOf(replacement);
            if(expected.isEmpty()||replacement.isEmpty()||!expected.keySet().containsAll(replacement.keySet()))
                throw invalid("Protected replacement requires original values for all changed fields");
            for(String field:expected.keySet())R8NativeSidecars.fieldOffset(record,field);
        }
    }
    /** A copy source and destination have already resolved actual region/lease/owner bounds. */
    record ByteEdit(Reg destination,Reg destinationExtent,Reg source,Reg sourceExtent,Reg count,boolean overlapAllowed){
        ByteEdit{Objects.requireNonNull(destination);Objects.requireNonNull(destinationExtent);Objects.requireNonNull(source);Objects.requireNonNull(sourceExtent);Objects.requireNonNull(count);}
    }
    record Staged(List<RecordEdit> records,List<ByteEdit> bytes,Reg reservation,Reg observation){
        Staged{records=List.copyOf(records);bytes=List.copyOf(bytes);Objects.requireNonNull(reservation);Objects.requireNonNull(observation);}
    }
    /** This is a compiler-side result of actual preflight emission, valid only for the current lock/pin scope. */
    record AccessPlan(Reference reference,Access access,Reg cell,Reg currentClock,boolean read,boolean write){}
    private record PreparedByte(ByteEdit edit,Reg reverse){}
    static final class Prepared {
        private final Staged staged;private final List<PreparedByte> bytes;private boolean used;
        private Prepared(Staged staged,List<PreparedByte> bytes){this.staged=staged;this.bytes=List.copyOf(bytes);}
    }
    private R8NativeMemoryTransaction(){}

    static AccessPlan preflight(R8WordBuilder b,Reg directory,Reg descriptorId,Reg referenceType,Reg pointeeType,Reg actor,Reg scope,
                                Reg size,long alignment,Reg currentClock,boolean read,boolean write,Label referenceFailure,Label race,Label invalid){
        nonzero(b,currentClock,invalid);
        Reference ref=reference(b,directory,descriptorId,referenceType,referenceFailure);
        require(b,not(b,eq(b,field(b,ref.allocation(),"AllocationHeader","kind"),b.literal(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","EXTERN_REGION")))),referenceFailure);
        Access access=access(b,directory,ref,actor,scope,size,alignment,write,false,referenceFailure);
        Reg cell=typedCell(b,directory,ref,pointeeType,size,read,referenceFailure);
        if(read)initialized(b,directory,access,referenceFailure);
        racePreflight(b,directory,ref,size,currentClock,write,race,invalid);
        return new AccessPlan(ref,access,cell,currentClock,read,write);
    }
    static RecordEdit fieldEdit(R8WordBuilder b,Reg record,String kind,Map<String,Reg> replacement){
        Map<String,Reg> before=new LinkedHashMap<>();for(String field:replacement.keySet())before.put(field,field(b,record,kind,field));
        return new RecordEdit(record,kind,before,replacement);
    }
    /** Validate every original record and every physical copy range before the first user-region or protected-state mutation. */
    static void commit(R8WordBuilder b,Staged staged,Label preflightFailure){
        apply(b,prepare(b,staged,preflightFailure));
    }
    static Prepared prepare(R8WordBuilder b,Staged staged,Label preflightFailure){
        nonzero(b,staged.reservation(),preflightFailure);nonzero(b,staged.observation(),preflightFailure);
        List<Reg> editedAddresses=new ArrayList<>();
        for(RecordEdit edit:staged.records()){
            pointer(b,edit.address(),8,preflightFailure);
            checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.stride(edit.record())),preflightFailure);
            for(var expectation:edit.expected().entrySet())equal(b,field(b,edit.address(),edit.record(),expectation.getKey()),expectation.getValue(),preflightFailure);
            for(String field:edit.replacement().keySet()){
                Reg address=checkedAdd(b,edit.address(),b.literal(R8NativeSidecars.fieldOffset(edit.record(),field)),preflightFailure);
                for(Reg prior:editedAddresses)constant(b,eq(b,address,prior),0,preflightFailure);
                editedAddresses.add(address);
            }
        }
        List<PreparedByte> copies=new ArrayList<>();
        for(ByteEdit edit:staged.bytes()){
            atMost(b,edit.count(),edit.destinationExtent(),preflightFailure);atMost(b,edit.count(),edit.sourceExtent(),preflightFailure);
            Reg dstEnd=checkedAdd(b,edit.destination(),edit.count(),preflightFailure),srcEnd=checkedAdd(b,edit.source(),edit.count(),preflightFailure);
            Reg overlap=and(b,not(b,eq(b,edit.count(),b.literal(0))),and(b,ult(b,edit.destination(),srcEnd),ult(b,edit.source(),dstEnd)));
            if(!edit.overlapAllowed())constant(b,overlap,0,preflightFailure);
            copies.add(new PreparedByte(edit,and(b,overlap,ult(b,edit.source(),edit.destination()))));
        }
        return new Prepared(staged,copies);
    }
    static void apply(R8WordBuilder b,Prepared prepared){
        if(prepared.used)throw invalid("Actual staged memory mutation already emitted");prepared.used=true;
        // All checks and actual reservation are complete; no failing guard is permitted in the write sequence.
        for(PreparedByte item:prepared.bytes){
            ByteEdit edit=item.edit();Label forward=b.label("staged-copy-forward"),done=b.label("staged-copy-observed");
            b.branchZero(item.reverse(),forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),true);b.jump(done);
            b.mark(forward);copyCommitted(b,edit.destination(),edit.source(),edit.count(),false);b.mark(done);
        }
        for(RecordEdit edit:prepared.staged.records())for(var replacement:edit.replacement().entrySet())
            setField(b,edit.address(),edit.record(),replacement.getKey(),replacement.getValue());
    }
    private static void copyCommitted(R8WordBuilder b,Reg dst,Reg src,Reg size,boolean backward){
        Reg i=b.fresh();if(backward)b.move(i,size);else b.literal(i,0);
        Label loop=b.label("staged-copy"),done=b.label("staged-copy-done");
        b.mark(loop);
        if(backward){b.branchZero(i,done);b.move(i,sub(b,i,b.literal(1)));}
        else b.branchZero(ult(b,i,size),done);
        b.storeByte(add(b,dst,i),0,loadByte(b,add(b,src,i),0));
        if(!backward)b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Lookup exact declared bitmap backing before the staged typed-store commit; UNKNOWN bits are not inferred. */
    record BitmapPlan(Table initialized,Table known,Reg offset,Reg count){}
    static BitmapPlan bitmapPlan(R8WordBuilder b,Reg directory,Access access,Label fail){
        String map="InitMapRecord";
        Reg size=field(b,access.initMap(),map,"byte_size"),offset=access.offset(),count=access.size();
        atMost(b,count,checkedSubtract(b,size,offset,fail),fail);
        Reg bitBytes=add(b,binary(b,"LSHR",size,b.literal(3)),not(b,eq(b,and(b,size,b.literal(7)),b.literal(0))));
        Table initialized=slice(b,directory,field(b,access.initMap(),map,"initialized_bits"),"INIT_BITMAP",fail);
        equal(b,initialized.used(),bitBytes,fail);
        // The knownness map, where present, is an exact protected slice. For a known map no separate backing is needed.
        Reg knownId=field(b,access.initMap(),map,"known_bits");
        Label allKnown=b.label("bitmap-all-known"),ready=b.label("bitmap-known-ready");
        Reg base=b.fresh(),used=b.fresh(),extent=b.fresh(),capacity=b.fresh(),descriptor=b.fresh();
        b.branchZero(knownId,allKnown);
        Table known=slice(b,directory,knownId,"INIT_BITMAP",fail);equal(b,known.used(),bitBytes,fail);
        b.move(base,known.base());b.move(used,known.used());b.move(extent,known.extent());b.move(capacity,known.capacity());b.move(descriptor,known.descriptor());b.jump(ready);
        b.mark(allKnown);expectedField(b,access.initMap(),map,"evidence",R8NativeSidecars.enumCode("ENUM_INIT_EVIDENCE","KNOWN"),fail);
        for(Reg r:List.of(base,used,extent,capacity,descriptor))b.literal(r,0);
        b.mark(ready);return new BitmapPlan(initialized,new Table(descriptor,base,used,capacity,extent,"INIT_BITMAP",1),offset,count);
    }
    /** A staged store sets both initialized and knownness bytes after actual complete write. */
    static void markBytes(R8WordBuilder b,BitmapPlan plan,boolean initialized){
        Reg i=b.fresh();b.literal(i,0);
        Label loop=b.label("bitmap-commit"),skip=b.label("bitmap-known-absent"),done=b.label("bitmap-commit-done");
        b.mark(loop);b.branchZero(ult(b,i,plan.count()),done);
        Reg index=add(b,plan.offset(),i),byteOffset=binary(b,"LSHR",index,b.literal(3)),shift=and(b,index,b.literal(7));
        Reg mask=binary(b,"SHL",b.literal(1),shift),address=add(b,plan.initialized().base(),byteOffset),previous=loadByte(b,address,0);
        Reg value=initialized?binary(b,"OR",previous,mask):and(b,previous,binary(b,"XOR",mask,b.literal(0xff)));
        b.storeByte(address,0,value);
        b.branchZero(plan.known().base(),skip);Reg knownAddress=add(b,plan.known().base(),byteOffset);
        b.storeByte(knownAddress,0,binary(b,"OR",loadByte(b,knownAddress,0),mask));
        b.mark(skip);b.move(i,add(b,i,b.literal(1)));b.jump(loop);b.mark(done);
    }
    /** Every newly inserted row is a complete typed protected record. Keys are the frozen per-table tuple. */
    record NewRecord(String kind,Map<String,Reg> fields){
        NewRecord{
            Objects.requireNonNull(kind);fields=Map.copyOf(fields);
            if(!fields.keySet().equals(R8NativeSidecars.geometry(kind).fields().stream().map(R8NativeSidecars.Field::name).collect(java.util.stream.Collectors.toSet())))
                throw invalid("Incomplete native staged metadata record "+kind);
        }
    }
    private record Insertion(NewRecord record,Reg index,Reg destination,Reg moveDestination,Reg moveBytes){}
    static final class PreparedInsertion {
        private final Table table;private final List<Insertion> insertions;private final Reg finalUsed;private boolean used;
        private PreparedInsertion(Table table,List<Insertion> insertions,Reg finalUsed){this.table=table;this.insertions=List.copyOf(insertions);this.finalUsed=finalUsed;}
    }
    private static Reg less(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg less=b.literal(0),same=b.literal(1);
        for(int i=0;i<a.size();i++){less=binary(b,"OR",less,and(b,same,ult(b,a.get(i),c.get(i))));same=and(b,same,eq(b,a.get(i),c.get(i)));}
        return less;
    }
    private static Reg same(R8WordBuilder b,List<Reg> a,List<Reg> c){
        Reg equal=b.literal(1);for(int i=0;i<a.size();i++)equal=and(b,equal,eq(b,a.get(i),c.get(i)));return equal;
    }
    /** Capacity is the actual preallocated, charged table capacity; no metadata growth is inferred. */
    static PreparedInsertion prepareInsertion(R8WordBuilder b,Table table,List<String> keyFields,List<NewRecord> sorted,Label fail){
        if(sorted.isEmpty()||keyFields.isEmpty())throw invalid("Exact nonempty native table insertion required");
        Reg finalUsed=checkedAdd(b,table.used(),b.literal(sorted.size()),fail);atMost(b,finalUsed,table.capacity(),fail);
        List<List<Reg>> keys=new ArrayList<>();
        for(NewRecord value:sorted){
            if(!value.kind().equals(table.kind()))throw invalid("Native insertion record/table differs");
            List<Reg> key=keyFields.stream().map(value.fields()::get).toList();
            if(key.stream().anyMatch(Objects::isNull))throw invalid("Unknown protected insertion key");
            if(!keys.isEmpty())require(b,less(b,keys.get(keys.size()-1),key),fail);keys.add(key);
        }
        List<Insertion> result=new ArrayList<>();
        // Largest first; subsequent, smaller keys keep their original insertion indices.
        for(int k=sorted.size()-1;k>=0;k--){
            List<Reg> key=keys.get(k);Reg index=b.fresh();b.literal(index,0);
            Label scan=b.label("metadata-insert-scan"),advance=b.label("metadata-insert-next"),found=b.label("metadata-insert-found");
            b.mark(scan);b.branchZero(ult(b,index,table.used()),found);
            Reg existing=row(b,table,index,fail);List<Reg> existingKey=keyFields.stream().map(field->field(b,existing,table.kind(),field)).toList();
            constant(b,same(b,existingKey,key),0,fail);b.branchZero(less(b,existingKey,key),found);
            b.jump(advance);b.mark(advance);b.move(index,add(b,index,b.literal(1)));b.jump(scan);b.mark(found);
            Reg used=add(b,table.used(),b.literal(sorted.size()-1-k));
            Reg bytes=checkedMultiply(b,checkedSubtract(b,used,index,fail),table.stride(),fail);
            Reg offset=checkedMultiply(b,index,table.stride(),fail),destination=checkedAdd(b,table.base(),offset,fail);
            Reg move=checkedAdd(b,destination,b.literal(table.stride()),fail);
            atMost(b,bytes,checkedSubtract(b,table.extent(),checkedAdd(b,offset,b.literal(table.stride()),fail),fail),fail);
            result.add(new Insertion(sorted.get(k),index,destination,move,bytes));
        }
        return new PreparedInsertion(table,result,finalUsed);
    }
    static void applyInsertion(R8WordBuilder b,PreparedInsertion prepared){
        if(prepared.used)throw invalid("Actual metadata insertion already emitted");prepared.used=true;
        for(Insertion item:prepared.insertions){
            copyCommitted(b,item.moveDestination(),item.destination(),item.moveBytes(),true);
            for(R8NativeSidecars.Field field:R8NativeSidecars.geometry(item.record().kind()).fields())
                setField(b,item.destination(),item.record().kind(),field.name(),item.record().fields().get(field.name()));
        }
        setField(b,prepared.table.descriptor(),"TableDescriptor","used_count",prepared.finalUsed);
    }
}
