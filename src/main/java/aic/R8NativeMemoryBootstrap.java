package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.Geometry;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Initialize the actual process-local protected D08 directory before publishing RuntimeContext. */
final class R8NativeMemoryBootstrap {
    private static final String ROOT="MemoryDirectoryPrefix",TABLE="TableDescriptor";
    private static final BigInteger ZERO=BigInteger.ZERO;
    private static final List<Geometry> TABLES=R8NativeSidecars.geometries().stream().filter(row->row.tableOrdinal()!=null).sorted(Comparator.comparingInt(Geometry::tableOrdinal)).toList();
    private R8NativeMemoryBootstrap(){}

    record Table(Geometry geometry,long generation,int capacity,Region backing,List<RecordImage> initial){
        Table{Objects.requireNonNull(geometry);initial=List.copyOf(initial);require(generation>0&&capacity>=initial.size()&&(capacity==0)==(backing==null),"Invalid actual memory directory table grant");}
    }
    record Admission(Ref reservation,Ref actualAdmission,Ref actualHeapAccounting,long processScope,long domainGeneration,
                     Region directory,List<Table> tables,long admittedHeapUsed){
        Admission{Objects.requireNonNull(reservation);Objects.requireNonNull(actualAdmission);Objects.requireNonNull(actualHeapAccounting);Objects.requireNonNull(directory);tables=List.copyOf(tables);require(processScope>0&&domainGeneration>0&&admittedHeapUsed>=0,"Invalid protected memory directory admission");}
    }
    record Publication(Ref reservation,Ref started,Ref observed,BigInteger directoryAddress,long directoryCharge,long processScope,long domainGeneration){
        Publication{Objects.requireNonNull(reservation);Objects.requireNonNull(started);Objects.requireNonNull(observed);Objects.requireNonNull(directoryAddress);require(directoryAddress.signum()>0&&directoryCharge>0&&processScope>0&&domainGeneration>0,"Actual memory directory publication identity unavailable");}
    }
    record Result(Admission admission,Publication publication){Result{Objects.requireNonNull(admission);Objects.requireNonNull(publication);}}

    /** Actual OS controller owns this mapping, exact resource reservation and all initial identity/row evidence.
     * Bootstrap backing is allocated before payload and cannot be reached by an untrusted user pointer. */
    interface Controller extends R8NativeSidecars.Authority {
        Admission prepare(Binding binding,R8NativeLedgerBootstrap.Result ledger,List<Geometry> exactTables)throws R8ExecutionGuard.GuardFailure;
        void verifyAdmission(Binding binding,R8NativeLedgerBootstrap.Result ledger,Admission actual)throws R8ExecutionGuard.GuardFailure;
        Claim claim(Binding binding,Admission actual)throws R8ExecutionGuard.GuardFailure;
        void verifyClaim(Binding binding,Admission actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        byte[] read(Admission actual,Region region,long offset,int count)throws R8ExecutionGuard.GuardFailure;
        void write(Admission actual,Claim started,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure;
        void fence(Admission actual,Claim started)throws R8ExecutionGuard.GuardFailure;
        Publication publish(Binding binding,Admission actual,Claim started)throws R8ExecutionGuard.GuardFailure;
        void verifyPublication(Binding binding,Admission actual,Claim started,Publication actualPublication)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Binding binding,Admission actual,Claim refusal)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Binding binding,Admission actual,Claim possibleStart)throws R8ExecutionGuard.GuardFailure;
    }

    static Result initialize(Binding binding,R8NativeLedgerBootstrap.Result ledger,Controller controller,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(binding);Objects.requireNonNull(ledger);Objects.requireNonNull(controller);Objects.requireNonNull(check);check.check();
        require(TABLES.size()==19&&R8NativeSidecars.stride(ROOT)==80&&R8NativeSidecars.stride(TABLE)==80,"Frozen memory directory geometry differs");
        Admission admitted;
        try{admitted=Objects.requireNonNull(controller.prepare(binding,ledger,TABLES));}
        catch(RuntimeException failure){throw unavailable("Actual protected memory bootstrap reservation unresolved",true,failure);}
        Claim started=null;boolean attempted=false,unstarted=false;
        try{
            controller.verifyAdmission(binding,ledger,admitted);validate(binding,ledger,admitted,controller,check);check.check();
            attempted=true;started=Objects.requireNonNull(controller.claim(binding,admitted));controller.verifyClaim(binding,admitted,started);
            require(admitted.reservation().equals(started.reservation()),"Actual protected directory START reservation differs");
            if(started.state()==ClaimState.PROVED_UNSTARTED){unstarted=true;throw unavailable("Actual protected memory directory proved unstarted",false,null);}
            if(started.state()!=ClaimState.STARTED)throw unavailable("Actual protected memory directory START unresolved",true,null);
            // Nothing is reset or reused: preexisting bytes prove a different occurrence.
            for(Region region:regions(admitted))zero(controller,admitted,region,0,region.bytes(),check);
            byte[] expected=directory(binding,ledger,admitted,controller);
            for(Table table:admitted.tables()){
                for(int i=0;i<table.initial().size();i++){
                    check.check();byte[] bytes=R8NativeSidecars.encode(table.initial().get(i),controller);
                    controller.write(admitted,started,table.backing(),Math.multiplyExact((long)i,table.geometry().stride()),bytes);
                }
            }
            controller.write(admitted,started,admitted.directory(),8,Arrays.copyOfRange(expected,8,expected.length));
            controller.fence(admitted,started);controller.write(admitted,started,admitted.directory(),0,Arrays.copyOf(expected,8));controller.fence(admitted,started);
            for(Table table:admitted.tables()){
                for(int i=0;i<table.initial().size();i++){
                    check.check();byte[] encoded=R8NativeSidecars.encode(table.initial().get(i),controller);
                    byte[] actual=read(controller,admitted,table.backing(),Math.multiplyExact((long)i,table.geometry().stride()),encoded.length);
                    require(Arrays.equals(encoded,actual),"Actual protected directory initial record readback differs");
                    R8NativeSidecars.verify(R8NativeSidecars.decode(table.geometry().id(),actual,0),controller);
                }
                if(table.backing()!=null){long used=Math.multiplyExact((long)table.initial().size(),table.geometry().stride());zero(controller,admitted,table.backing(),used,table.backing().bytes()-used,check);}
            }
            byte[] actual=read(controller,admitted,admitted.directory(),0,expected.length);require(Arrays.equals(expected,actual),"Actual protected memory directory readback differs");
            R8NativeSidecars.verifyMemoryDirectory(actual,admitted.directory().address(),controller);
            Publication published=Objects.requireNonNull(controller.publish(binding,admitted,started));controller.verifyPublication(binding,admitted,started,published);
            require(published.reservation().equals(admitted.reservation())&&published.started().equals(started.evidence())&&!published.observed().equals(started.evidence())&&published.directoryAddress().equals(admitted.directory().address())&&published.directoryCharge()==admitted.directory().charge()&&published.processScope()==admitted.processScope()&&published.domainGeneration()==admitted.domainGeneration(),"Actual protected directory publication lineage differs");
            return new Result(admitted,published);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            if(!attempted||unstarted){
                try{controller.cancelUnstarted(binding,admitted,unstarted?started:null);}
                catch(RuntimeException|R8ExecutionGuard.GuardFailure release){failure.addSuppressed(release);throw held(controller,binding,admitted,started,failure);}
                if(failure instanceof R8ExecutionGuard.GuardFailure guard)throw guard;
                throw unavailable("Protected memory bootstrap refused before START",false,failure);
            }
            throw held(controller,binding,admitted,started,failure);
        }
    }

    private static void validate(Binding binding,R8NativeLedgerBootstrap.Result ledger,Admission actual,Controller controller,R8SymbolJson.Checkpoint check){
        require(actual.directory().bytes()==1600&&actual.tables().size()==TABLES.size(),"Actual memory root extent or descriptor population differs");
        require(ledger.publication().ledgerAddress().equals(ledger.admission().ledger().address()),"Actual shared ledger root identity differs");
        var run=binding.runtime();controller.processIdentity(n(run.runtimeInstance()),n(actual.domainGeneration()),n(actual.processScope()));controller.commonLedger(n(run.runtimeInstance()),n(run.ledgerId()),n(run.generation()),n(run.authorityId()));
        for(int i=0;i<TABLES.size();i++){
            check.check();Table table=actual.tables().get(i);Geometry geometry=TABLES.get(i);require(table.geometry()==geometry&&geometry.tableOrdinal()==i,"Actual memory table order differs from D08");
            if(table.capacity()>0)require(table.backing().bytes()==Math.multiplyExact((long)table.capacity(),geometry.stride()),"Actual memory table backing extent differs");
            List<BigInteger> previous=null;
            for(RecordImage row:table.initial()){
                check.check();require(row.geometry()==geometry,"Initial memory table contains a different actual record geometry");R8NativeSidecars.verify(row,controller);
                if(geometry.id().equals("IdentityRecord"))R8NativeSidecars.verifyIdentity(row,controller);
                if(geometry.id().equals("SliceDescriptor"))R8NativeSidecars.verifySlice(row,controller);
                List<BigInteger> current=key(row);require(previous==null||compare(previous,current)<0,"Initial memory table key order or uniqueness differs");previous=current;
            }
        }
        Map<Long,Allocation> charged=new LinkedHashMap<>();List<Region> regions=regions(actual);long chargeBytes=0;
        for(int i=0;i<regions.size();i++){
            check.check();Region region=regions.get(i);controller.protectedExtent(region.address(),n(region.bytes()),8,n(region.charge()));
            require(region.address().mod(n(8)).signum()==0,"Actual memory bootstrap region is unaligned");
            for(int j=0;j<i;j++)require(disjoint(region.address(),region.bytes(),regions.get(j).address(),regions.get(j).bytes()),"Overlapping protected directory subregions");
            for(Region shared:ledgerRegions(ledger))require(disjoint(region.address(),region.bytes(),shared.address(),shared.bytes()),"Local memory bootstrap overlaps shared ledger backing");
            Allocation prior=charged.putIfAbsent(region.charge(),region.allocation());require(prior==null||prior.equals(region.allocation()),"Actual native bootstrap allocation charge identity differs");
            if(prior==null)chargeBytes=Math.addExact(chargeBytes,region.allocation().chargedBytes());
        }
        List<Allocation> allocations=new ArrayList<>(charged.values());for(int i=0;i<allocations.size();i++)for(int j=0;j<i;j++)require(disjoint(allocations.get(i).base(),allocations.get(i).mappedBytes(),allocations.get(j).base(),allocations.get(j).mappedBytes()),"Distinct memory bootstrap allocations overlap");
        require(chargeBytes<=actual.admittedHeapUsed()&&actual.admittedHeapUsed()<=binding.grant().profile().cap("native_heap"),"Actual memory bootstrap backing omitted from selected native heap accounting");
    }
    private static List<Region> regions(Admission actual){List<Region> regions=new ArrayList<>();regions.add(actual.directory());for(Table table:actual.tables())if(table.backing()!=null)regions.add(table.backing());return regions;}
    private static List<Region> ledgerRegions(R8NativeLedgerBootstrap.Result ledger){var a=ledger.admission();List<Region> regions=new ArrayList<>();regions.add(a.ledger());for(var table:List.of(a.counters(),a.depths(),a.denials())){regions.add(table.descriptor());if(table.backing()!=null)regions.add(table.backing());}return regions;}
    private static byte[] directory(Binding binding,R8NativeLedgerBootstrap.Result ledger,Admission actual,Controller controller){
        var run=binding.runtime();byte[] magic="AICMEM1\0".getBytes(StandardCharsets.US_ASCII);BigInteger word=new BigInteger(Long.toUnsignedString(ByteBuffer.wrap(magic).order(ByteOrder.LITTLE_ENDIAN).getLong()));
        RecordImage root=image(ROOT,word,n(1),n(80),n(run.runtimeInstance()),n(actual.domainGeneration()),n(actual.processScope()),ledger.publication().ledgerAddress(),ZERO,n(19),n(actual.directory().charge()));
        ByteBuffer bytes=ByteBuffer.allocate(1600).order(ByteOrder.LITTLE_ENDIAN);bytes.put(R8NativeSidecars.encode(root,controller));
        for(Table table:actual.tables())bytes.put(R8NativeSidecars.encode(image(TABLE,n(table.geometry().tableOrdinal()+1),n(table.generation()),table.backing()==null?ZERO:table.backing().address(),n(table.initial().size()),n(table.capacity()),n(table.geometry().stride()),table.backing()==null?ZERO:n(table.backing().bytes()),table.backing()==null?ZERO:n(table.backing().charge()),ZERO,ZERO),controller));
        require(!bytes.hasRemaining(),"Exact protected directory encoding length differs");return bytes.array();
    }
    private static RecordImage image(String kind,BigInteger... words){Geometry geometry=R8NativeSidecars.geometry(kind);require(words.length==geometry.fields().size(),"Protected record word population differs");Map<String,BigInteger> values=new LinkedHashMap<>();for(int i=0;i<words.length;i++)values.put(geometry.fields().get(i).name(),words[i]);return new RecordImage(geometry,values);}
    private static List<BigInteger> key(RecordImage row){return switch(row.geometry().id()){case "FreeIntervalRecord"->List.of(row.word("arena_id"),row.word("lower"));case "RaceIntervalRecord"->List.of(row.word("allocation_id"),row.word("generation"),row.word("lower"));default->List.of(row.word(row.geometry().fields().get(0).name()));};}
    private static int compare(List<BigInteger> first,List<BigInteger> second){for(int i=0;i<first.size();i++){int comparison=first.get(i).compareTo(second.get(i));if(comparison!=0)return comparison;}return 0;}
    private static boolean disjoint(BigInteger first,long firstBytes,BigInteger second,long secondBytes){return first.add(n(firstBytes)).compareTo(second)<=0||second.add(n(secondBytes)).compareTo(first)<=0;}
    private static BigInteger n(long value){return BigInteger.valueOf(value);}
    private static byte[] read(Controller controller,Admission actual,Region region,long offset,int count)throws R8ExecutionGuard.GuardFailure{require(region!=null&&offset>=0&&count>=0&&offset<=region.bytes()-count,"Actual protected directory read exceeds admitted region");byte[] bytes=Objects.requireNonNull(controller.read(actual,region,offset,count));require(bytes.length==count,"Actual protected directory read extent differs");return bytes;}
    private static void zero(Controller controller,Admission actual,Region region,long begin,long bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{for(long offset=0;offset<bytes;){check.check();int count=(int)Math.min(65536,bytes-offset);for(byte value:read(controller,actual,region,Math.addExact(begin,offset),count))require(value==0,"Protected bootstrap backing is not unused zero storage");offset+=count;}}
    private static R8ExecutionGuard.GuardFailure held(Controller controller,Binding binding,Admission admission,Claim started,Throwable cause){try{controller.holdUnknown(binding,admission,started);}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){cause.addSuppressed(hold);}return unavailable("Actual protected memory bootstrap state unresolved",true,cause);}
    private static R8ExecutionGuard.GuardFailure unavailable(String detail,boolean unknown,Throwable cause){var result=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",detail,unknown);if(cause!=null)result.addSuppressed(cause);return result;}
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
