package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import aic.R8NativeSidecars.RecordImage;
import aic.R8NativeLedgerBootstrap.Region;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Controller publication of exact stopped caller stack slices in existing DP08 protected tables. */
final class R8LinuxPublicCopyGrants {
    private static final String A="AllocationHeader", L="LeaseRecord", S="SliceDescriptor";
    interface Access {
        byte[] read(long address,int count)throws IOException;
        void compareAndWrite(long address,byte[] expected,byte[] replacement)throws IOException;
        String maps()throws IOException;
    }
    record Range(long address,long extent){
        Range{need(address>0&&extent>0&&address<=Long.MAX_VALUE-extent,"Actual copy write extent differs");}
        boolean covers(long at,long count){return count>=0&&at>=address&&count<=extent&&at-address<=extent-count;}
    }
    record Demand(String parameter,long offset,long extent,long alignment,boolean result,Map<String,Object> pointer,BigInteger initial,
                  long allocation,long generation,long lease,long init,long initialized,long cells,long leases){}
    record Reservation(Ref planRef,Map<String,Object> plan,List<Demand> demands,Ref evidence){
        Reservation{plan=R8ObjectModel.freezeMap(plan);demands=List.copyOf(demands);}
    }
    private record Active(Demand demand,long address,byte[] allocation,byte[] lease){}
    private static void need(boolean valid,String detail){if(!valid)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
    private static void same(Object a,Object b,String detail){need(Objects.equals(a,b),detail);}
    private static long n(Object raw){return R8Budget.unsigned(raw);}
    private static long f(RecordImage row,String name){return row.word(name).longValueExact();}
    private static long code(String domain,String value){return R8NativeSidecars.enumCode(domain,value);}
    private static Ref ref(Object raw){ContentRef c=ContentRef.read(raw);need(c.present(),"Actual copy source absent");return new Ref(c.artifactId(),c.sha256(),c.sizeBytes(),c.mediaType(),c.location());}
    private static Map<String,Object> read(R8GuardSupervisor s,Ref ref){s.verifyNativeAdmissionReference(ref);return s.readNativeAdmissionContent(ref);}
    private static Map<String,Object> proof(R8GuardSupervisor s,Ref ref,String kind){s.verifyControllerNativeProof(ref);var row=s.readNativeAdmissionContent(ref);same(kind,row.get("kind"),"Actual copy proof kind differs");return row;}
    private static byte[] word(long value){return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();}
    private static long word(byte[] bytes,int offset){return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(offset);}
    private static Map<String,Object> one(List<Map<String,Object>> rows){need(rows.size()==1,"Actual native copy plan occurrence absent or ambiguous");return rows.get(0);}
    static int count(Reservation r){return r==null?0:r.demands().size();}

    /** Reserve only metadata and monotone IDs before execution. No physical caller addresses exist yet. */
    static Reservation preallocate(R8ProtectedNativeManagedPlan.Binding binding,R8GuardSupervisor s,R8LinuxRuntimeRegistry registry,
                                   long stackGrant,long stackObservation,long owner,long scope,long lifetime,R8SymbolJson.Checkpoint check){
        var admitted=read(s,binding.plan().payload());var runner=read(s,ref(admitted.get("runner_ref")));
        Ref planRef=ref(runner.get("abi_witness_plan_ref"));var plan=read(s,planRef);
        if(!"ACTUAL_NATIVE_CONSUMER_WITNESS_PLAN".equals(plan.get("kind")))return null;
        var copies=Json.array(plan.get("actual_copy_regions"));if(copies.isEmpty())return null;
        same(binding.grant().target().id,plan.get("target_id"),"Actual caller copy target differs");
        var placement=read(s,ref(plan.get("actual_native_placement_ref")));
        same("ForeignNativePlacement/2",placement.get("kind"),"Actual classified ABI copy plan differs");
        same(plan.get("actual_hidden_return_placement"),placement.get("hidden_return"),"Actual hidden copy placement differs");
        var classified=Json.array(placement.get("copies")).stream().map(Json::object).toList();need(classified.size()==copies.size(),"Actual ABI copy population differs");
        var machine=read(s,ref(plan.get("actual_caller_machine_ref")));var frame=read(s,ref(machine.get("frame_ref")));
        same("NATIVE_CONSUMER_FRAME_PLAN",frame.get("kind"),"Actual caller frame differs");
        long frameBytes=n(frame.get("native_bytes")),outgoing=n(placement.get("stack_bytes"));
        var demands=new ArrayList<Demand>();var ids=new HashSet<String>();
        for(Object raw:copies){
            check.check();var c=Json.object(raw);String param=Json.text(c.get("parameter_id"));boolean result=Boolean.TRUE.equals(c.get("return_buffer"));
            long offset=n(c.get("offset")),extent=n(c.get("size")),alignment=n(c.get("alignment"));
            need(ids.add(param)&&extent>0&&alignment>0&&(alignment&(alignment-1))==0&&offset>=outgoing&&offset%alignment==0&&offset<=frameBytes-extent,"Actual copy escapes caller frame");
            for(Demand prior:demands)need(offset>=prior.offset()+prior.extent()||prior.offset()>=offset+extent,"Actual caller copy areas overlap");
            var cls=one(classified.stream().filter(r->param.equals(r.get("parameter_id"))).toList());
            same(c.get("size"),cls.get("extent"),"Actual copy extent differs");same(c.get("alignment"),cls.get("alignment"),"Actual copy alignment differs");same(result,cls.get("return_buffer"),"Actual copy direction differs");
            Map<String,Object> pointer;
            if(result)pointer=Json.object(placement.get("hidden_return"));
            else{var arg=one(Json.array(placement.get("arguments")).stream().map(Json::object).filter(r->param.equals(r.get("parameter_id"))).toList());same(true,arg.get("indirect"),"Actual copy argument not indirect");pointer=one(Json.array(arg.get("pieces")).stream().map(Json::object).toList());}
            same(param,pointer.get("param_id"),"Actual pointer source differs");same("64",pointer.get("bit_width"),"Actual copy pointer width differs");same(c.get("native_layout_ref"),pointer.get("native_layout_ref"),"Actual copy layout differs");
            var layout=read(s,ref(c.get("native_layout_ref")));same("NativeAbiLayout",layout.get("kind"),"Actual copy native layout differs");need(n(Json.object(layout.get("native")).get("size"))==extent,"Actual layout extent differs");
            int bytes=Math.toIntExact(Math.addExact(extent,7)/8);long alloc=registry.id(),gen=registry.id(),lease=registry.id(),init=registry.id();
            long initialized=registry.slice("INIT_BITMAP",bytes,new byte[bytes]),cells=registry.slice("ID_WORD",0,new byte[0]),leases=registry.slice("ID_WORD",1,word(lease));
            registry.add("InitMapRecord",init,extent,initialized,0,code("ENUM_INIT_EVIDENCE","KNOWN"),0);
            BigInteger initial=new BigInteger(Json.text(c.get("initial_bits_hex")),16);need(initial.signum()>=0&&initial.bitLength()<=Math.multiplyExact(extent,8),"Actual initial native copy bytes differ");
            demands.add(new Demand(param,offset,extent,alignment,result,Map.copyOf(pointer),initial,alloc,gen,lease,init,initialized,cells,leases));
        }
        Ref evidence=s.retainMetadata("linux-native-public-copy-preallocation",Json.obj("kind","ACTUAL_LINUX_NATIVE_PUBLIC_COPY_PREALLOCATION","identity",binding.plan().identity(),"actual_abi_plan_ref",planRef.wire(),"stack_grant",Long.toString(stackGrant),"stack_observation",Long.toString(stackObservation),"owner_actor",Long.toString(owner),"owner_scope",Long.toString(scope),"owner_lifetime",Long.toString(lifetime),"copy_population",demands.stream().map(d->Json.obj("parameter",d.parameter(),"offset",Long.toString(d.offset()),"extent",Long.toString(d.extent()),"result",d.result(),"allocation_id",Long.toString(d.allocation()),"generation",Long.toString(d.generation()),"lease_id",Long.toString(d.lease()))).toList(),"native_payload_unstarted",true));
        return new Reservation(planRef,plan,demands,evidence);
    }

    static final class Prepared{
        private final Reservation reserved;
        private final R8LinuxStartupCoordinator.Target target;
        private final R8NativeMemoryBootstrap.Result memory;
        private final R8GuardSupervisor supervisor;
        private final Region operationGuard,eventBacking;
        private final long stackGrant,stackObservation,owner,scope,lifetime;
        private final Map<Long,Range> bitmaps;
        private final List<Range> writable;
        private final List<Active> active=new ArrayList<>();
        private Ref admission;
        private boolean attempted,retired;
        Prepared(Reservation reserved,R8LinuxStartupCoordinator.Target target,R8NativeMemoryBootstrap.Result memory,long stackGrant,long stackObservation,long owner,long scope,long lifetime,Region operationGuard,Region eventBacking){
            this.operationGuard=operationGuard;this.eventBacking=eventBacking;this.reserved=reserved;this.target=target;this.memory=memory;this.stackGrant=stackGrant;this.stackObservation=stackObservation;this.owner=owner;this.scope=scope;this.lifetime=lifetime;supervisor=target.local().supervisor();
            supervisor.verifyControllerNativeProof(reserved.evidence());supervisor.verifyControllerNativeProof(memory.publication().observed());supervisor.verifyControllerNativeProof(target.initialStack().evidence());
            Map<Long,Range> maps=new LinkedHashMap<>();List<Range> ranges=new ArrayList<>();
            for(String type:List.of(A,L)){var t=table(type);need(t.capacity()-t.initial().size()>=reserved.demands().size(),"Actual reserved caller copy table capacity insufficient");ranges.add(new Range(t.backing().address().longValueExact(),t.backing().bytes()));ranges.add(new Range(descriptor(type)+24,8));}
            for(Demand d:reserved.demands()){
                RecordImage slice=table(S).initial().stream().filter(row->f(row,"slice_id")==d.initialized()).findFirst().orElseThrow();
                long bytes=Math.addExact(d.extent(),7)/8;need(f(slice,"used_count")==bytes&&f(slice,"backing_extent")==bytes,"Actual copy bitmap extent differs");Range r=new Range(f(slice,"base"),bytes);maps.put(d.initialized(),r);ranges.add(r);
            }
            bitmaps=Map.copyOf(maps);writable=List.copyOf(ranges);
        }
        List<Range> authorizedWriteRanges(){return writable;}
        private R8NativeMemoryBootstrap.Table table(String kind){return memory.admission().tables().get(R8NativeSidecars.geometry(kind).tableOrdinal());}
        private long descriptor(String kind){return Math.addExact(memory.publication().directoryAddress().longValueExact(),80L+80L*R8NativeSidecars.geometry(kind).tableOrdinal());}
        private void unlocked(Access access)throws IOException{
            byte[] root=access.read(memory.publication().directoryAddress().longValueExact(),80);
            need(word(root,56)==0&&word(root,24)==target.local().binding().runtime().runtimeInstance()&&word(root,40)==memory.admission().processScope()&&word(root,72)==memory.admission().directory().charge(),"Actual stopped copy directory identity/gate differs");
        }
        private record TableState(R8NativeMemoryBootstrap.Table table,long base,int used){}
        private TableState state(String kind,Access access)throws IOException{
            var t=table(kind);byte[] d=access.read(descriptor(kind),80);long base=word(d,16);
            need(word(d,0)==t.geometry().tableOrdinal()+1L&&word(d,8)==t.generation()&&base==t.backing().address().longValueExact()&&word(d,32)==t.capacity()&&word(d,40)==t.geometry().stride()&&word(d,48)==t.backing().bytes()&&word(d,56)==t.backing().charge()&&word(d,64)==0&&word(d,72)==0,"Actual stopped copy descriptor differs");
            int used=Math.toIntExact(word(d,24));need(used>=t.initial().size()&&used<=t.capacity(),"Actual copy used count differs");return new TableState(t,base,used);
        }
        private void insert(String kind,List<byte[]> records,Access access)throws IOException{
            var t=state(kind,access);int stride=t.table().geometry().stride();need(records.size()<=t.table().capacity()-t.used(),"Actual copy table capacity exhausted");
            byte[] old=access.read(t.base(),Math.multiplyExact(t.used()+records.size(),stride));List<byte[]> rows=new ArrayList<>();long last=0;
            for(int i=0;i<t.used();i++){byte[] row=Arrays.copyOfRange(old,i*stride,(i+1)*stride);long id=word(row,0);need(id>last,"Actual copy table not sorted");last=id;rows.add(row);}
            for(int i=t.used()*stride;i<old.length;i++)need(old[i]==0,"Actual unused copy table capacity changed");
            rows.addAll(records);rows.sort(Comparator.comparingLong(row->word(row,0)));last=0;ByteBuffer next=ByteBuffer.allocate(old.length);
            for(byte[] row:rows){long id=word(row,0);need(row.length==stride&&id>last,"Actual copy row ID reused");last=id;next.put(row);}
            access.compareAndWrite(t.base(),old,next.array());access.compareAndWrite(descriptor(kind)+24,word(t.used()),word(rows.size()));
            need(Arrays.equals(access.read(t.base(),old.length),next.array())&&state(kind,access).used()==rows.size(),"Actual copy table readback differs");
        }
        private long lookup(String kind,long id,Access access)throws IOException{
            var t=state(kind,access);int stride=t.table().geometry().stride(),lo=0,hi=t.used();
            while(lo<hi){int mid=(lo+hi)>>>1;long address=Math.addExact(t.base(),Math.multiplyExact((long)mid,stride)),key=word(access.read(address,8),0);if(key==id)return address;if(key<id)lo=mid+1;else hi=mid;}
            throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual registered caller copy row absent");
        }
        private void contained(long address,long extent,String maps){
            need(address>=target.initialStack().stackLower()&&address<=target.initialStack().stackUpper()-extent,"Actual copy exceeds admitted primary stack");
            int count=0;for(String line:maps.lines().toList()){String[] fields=line.trim().split("\\s+",6);if(fields.length!=6||!fields[1].equals("rw-p")||!fields[5].equals("[stack]"))continue;String[] bounds=fields[0].split("-");long low=Long.parseUnsignedLong(bounds[0],16),high=Long.parseUnsignedLong(bounds[1],16);if(low>=0&&high>low&&address>=low&&address<=high-extent)count++;}need(count==1,"Actual native copy mapping differs");
        }
        synchronized Ref admit(R8LinuxNativeCallSnapshot before,Ref entryRef,long callSp,Access access)throws IOException{
            need(!attempted&&!retired&&before!=null&&callSp==before.stackPointer(),"Actual copy admission occurrence differs");attempted=true;unlocked(access);
            var entry=proof(supervisor,entryRef,"ACTUAL_LINUX_NATIVE_EXPORT_ENTRY");var identity=Json.object(entry.get("identity"));var process=Json.object(entry.get("process"));
            same(target.local().lease().runId(),identity.get("runId"),"Actual copy run differs");same(target.local().lease().operationId(),identity.get("operationId"),"Actual copy operation differs");same(target.local().lease().leaseId(),identity.get("leaseId"),"Actual copy lease differs");
            same(Long.toString(target.root().birth().identity().pid()),process.get("pid"),"Actual copy process differs");same(target.root().birth().identity().generation(),process.get("generation"),"Actual copy generation differs");
            R8LinuxNativeAbiWitness.verifyStop(supervisor,before,identity,process);same(before.installation().wire(),entry.get("actual_installation_ref"),"Actual copy entry installation differs");
            var installed=proof(supervisor,before.installation(),"ACTUAL_LINUX_NATIVE_CALL_TRAP_INSTALLATION");same(reserved.planRef().wire(),installed.get("abi_plan_ref"),"Actual copy ABI plan differs");
            same(Long.toString(callSp),entry.get("caller_stack_pointer"),"Actual copy call stack differs");same(Long.toString(before.continuation()),entry.get("actual_return_address"),"Actual copy entry continuation differs");
            byte[] entryStack=raw(entry,"actual_stack_ref");var nativeTarget=R8Product.Target.from(Json.text(reserved.plan().get("target_id")));
            var regs=R8LinuxSyscallTrace.decodeCallRegisters(nativeTarget,raw(entry,"actual_raw_gp_ref"),raw(entry,"actual_raw_fp_ref"));
            same(Long.toString(regs.pc()),entry.get("program_counter"),"Actual copy entry PC differs");same(Long.toString(regs.sp()),entry.get("stack_pointer"),"Actual copy entry SP differs");
            List<Map<String,Object>> observations=new ArrayList<>();long total=0;
            for(Demand d:reserved.demands()){
                long address=Math.addExact(callSp,d.offset());need(address%d.alignment()==0,"Actual copy address misaligned");contained(address,d.extent(),access.maps());BigInteger pointer=BigInteger.valueOf(address);
                same(pointer,carrier(d.pointer(),before.registers(),before.stack()),"Actual caller copy pointer differs");same(pointer,carrier(d.pointer(),regs.registers(),entryStack),"Actual received copy pointer differs");
                int offset=Math.toIntExact(d.offset()),size=Math.toIntExact(d.extent());need(offset<=before.stack().length-size&&offset<=entryStack.length-size,"Actual copy stop bytes truncated");byte[] expected=Arrays.copyOfRange(before.stack(),offset,offset+size);
                need(Arrays.equals(expected,Arrays.copyOfRange(entryStack,offset,offset+size))&&Arrays.equals(expected,access.read(address,size))&&little(expected).equals(d.initial()),"Actual copy bytes changed or not admitted");
                Range bitmap=bitmaps.get(d.initialized());byte[] init=new byte[Math.toIntExact(bitmap.extent())];Arrays.fill(init,(byte)255);if(d.extent()%8!=0)init[init.length-1]=(byte)((1<<(d.extent()%8))-1);
                access.compareAndWrite(bitmap.address(),new byte[init.length],init);need(Arrays.equals(init,access.read(bitmap.address(),init.length)),"Actual copy bitmap readback differs");
                int rights=d.result()?3:1;
                byte[] allocation=words(A,d.allocation(),d.generation(),code("ENUM_ALLOCATION_KIND","STACK"),code("ENUM_ALLOC_STATE","LIVE"),d.extent(),d.alignment(),address,d.extent(),owner,scope,rights,code("ENUM_SHARED_MODE","EXCLUSIVE"),0,d.init(),d.cells(),d.leases(),1,stackGrant,stackGrant,lifetime);
                byte[] lease=words(L,d.lease(),d.allocation(),d.generation(),scope,0,d.extent(),code("ENUM_LEASE_ACCESS",d.result()?"WRITE":"READ"),0,code("ENUM_LEASE_STATE","ACTIVE"),1,0,stackGrant);
                active.add(new Active(d,address,allocation,lease));total=Math.addExact(total,d.extent());observations.add(Json.obj("parameter",d.parameter(),"address",Long.toString(address),"extent",Long.toString(d.extent()),"initial_sha256",Archive.sha256(expected),"allocation_id",Long.toString(d.allocation()),"generation",Long.toString(d.generation()),"lease_id",Long.toString(d.lease()),"rights",Integer.toString(rights),"return_buffer",d.result()));
            }
            insert(L,active.stream().map(Active::lease).toList(),access);insert(A,active.stream().map(Active::allocation).toList(),access);unlocked(access);
            admission=supervisor.retainMetadata("linux-native-public-copy-admission",Json.obj("kind","ACTUAL_LINUX_NATIVE_PUBLIC_COPY_ADMISSION","identity",identity,"process",process,"actual_preallocation_ref",reserved.evidence().wire(),"actual_entry_ref",entryRef.wire(),"actual_before_ref",before.evidence().wire(),"actual_memory_publication_ref",memory.publication().observed().wire(),"actual_initial_stack_ref",target.initialStack().evidence().wire(),"stack_grant",Long.toString(stackGrant),"stack_observation",Long.toString(stackObservation),"actual_existing_stack_bytes",Long.toString(total),"additional_heap_charge_bytes","0","actual_copy_regions",observations,"actual_protected_record_readback",true));
            return admission;
        }
        synchronized Ref retire(R8LinuxNativeCallSnapshot after,Access access)throws IOException{
            need(admission!=null&&!retired&&active.size()==reserved.demands().size(),"Actual public copy admission incomplete");unlocked(access);
            var p=proof(supervisor,admission,"ACTUAL_LINUX_NATIVE_PUBLIC_COPY_ADMISSION");R8LinuxNativeAbiWitness.verifyStop(supervisor,after,Json.object(p.get("identity")),Json.object(p.get("process")));
            List<Map<String,Object>> eventReceipts=verifyEvents(access);List<Map<String,Object>> rows=new ArrayList<>();for(Active x:active){
                Demand d=x.demand();long allocation=lookup(A,d.allocation(),access),lease=lookup(L,d.lease(),access);byte[] a=x.allocation(),l=x.lease();
                need(Arrays.equals(a,access.read(allocation,a.length))&&Arrays.equals(l,access.read(lease,l.length)),"Actual pinned caller copy grant changed");
                int offset=Math.toIntExact(d.offset()),size=Math.toIntExact(d.extent());need(after.stackPointer()+offset==x.address()&&offset<=after.stack().length-size,"Actual returned copy frame differs");
                byte[] bytes=Arrays.copyOfRange(after.stack(),offset,offset+size);need(Arrays.equals(bytes,access.read(x.address(),size)),"Actual caller copy result readback differs");
                if(!d.result())need(little(bytes).equals(d.initial()),"Actual read-only caller copy changed");
                byte[] endedLease=l.clone(),ended=a.clone();put(endedLease,L,"state",code("ENUM_LEASE_STATE","RELEASED"));put(endedLease,L,"pin_count",0);put(ended,A,"state",code("ENUM_ALLOC_STATE","RETIRED"));put(ended,A,"pin_count",0);put(ended,A,"physical_base",0);
                access.compareAndWrite(lease,l,endedLease);access.compareAndWrite(allocation,a,ended);
                need(Arrays.equals(endedLease,access.read(lease,endedLease.length))&&Arrays.equals(ended,access.read(allocation,ended.length)),"Actual copy tombstone readback differs");rows.add(Json.obj("parameter",d.parameter(),"allocation_id",Long.toString(d.allocation()),"lease_id",Long.toString(d.lease()),"actual_after_sha256",Archive.sha256(bytes),"return_buffer",d.result()));
            }
            unlocked(access);retired=true;return supervisor.retainMetadata("linux-native-public-copy-retirement",Json.obj("kind","ACTUAL_LINUX_NATIVE_PUBLIC_COPY_RETIREMENT","identity",p.get("identity"),"process",p.get("process"),"actual_admission_ref",admission.wire(),"actual_after_ref",after.evidence().wire(),"actual_retired_regions",rows,"actual_copy_events",eventReceipts,"actual_pin_retired",true));
        }
        private List<Map<String,Object>> verifyEvents(Access access)throws IOException{
            byte[] root=access.read(operationGuard.address().longValueExact(),R8NativeOperationGuardRoot.BYTES);
            long base=word(root,104),capacity=word(root,112),used=word(root,160),charge=word(root,120),extent=Math.multiplyExact(capacity,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES);
            need(charge==eventBacking.charge()&&base>=eventBacking.address().longValueExact()&&extent<=eventBacking.bytes()&&base-eventBacking.address().longValueExact()<=eventBacking.bytes()-extent&&used>=0&&used<=capacity,"Actual copy event table backing differs");
            Map<Long,Map<Long,byte[]>> events=new LinkedHashMap<>();for(Active x:active)events.put(x.demand().allocation(),new LinkedHashMap<>());
            for(long i=0;i<used;i++){
                byte[] row=access.read(Math.addExact(base,Math.multiplyExact(i,R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES)),R8NativeOperationGuardRoot.MEMORY_EVENT_BYTES);long kind=word(row,72);
                if(kind<111||kind>113)continue;
                long alloc=word(row,160);var selected=events.get(alloc);need(selected!=null&&selected.putIfAbsent(kind,row)==null,"Actual copy observation origin or occurrence differs");
            }
            List<Map<String,Object>> receipts=new ArrayList<>();
            for(Active x:active){
                Demand d=x.demand();var rows=events.get(d.allocation());need(rows.keySet().equals(d.result()?Set.of(111L,112L,113L):Set.of(111L)),"Actual native copy admission/start/completion observation absent");
                long predecessor=0,source=0,plan=0;
                for(long kind:d.result()?new long[]{111,112,113}:new long[]{111}){
                    byte[] row=rows.get(kind);long observation=word(row,0);
                    need(observation>0&&word(row,8)>0&&word(row,16)==target.local().binding().runtime().runtimeInstance()&&word(row,24)==target.local().binding().runtime().generation()&&word(row,40)==owner&&word(row,80)==R8NativeOperationEvents.KNOWN&&word(row,88)==charge&&word(row,104)==scope,"Actual protected copy observation owner/runtime differs");
                    need(word(row,144)>0&&word(row,152)>0&&word(row,32)==word(row,152)&&word(row,168)==d.generation()&&word(row,176)==d.lease()&&word(row,184)==x.address()&&word(row,192)==d.extent()&&word(row,200)==(d.result()?1:0)&&word(row,208)==stackGrant&&word(row,216)==predecessor,"Actual protected copy observation source or predecessor differs");
                    if(predecessor==0){source=word(row,152);plan=word(row,144);}else need(source==word(row,152)&&plan==word(row,144),"Actual protected copy observation source changed");
                    Ref retained=supervisor.retainNativeWitnessBytes("linux-native-public-copy-event","application/octet-stream",row);receipts.add(Json.obj("parameter",d.parameter(),"phase",Long.toString(kind),"event_id",Long.toString(observation),"actual_event_row_ref",retained.wire()));predecessor=observation;
                }
            }
            return receipts;
        }
        private byte[] raw(Map<String,Object> row,String field){Ref source=Ref.read(row.get(field));supervisor.verifyControllerNativeProof(source);return supervisor.readNativeAdmissionBytes(source);}
    }
    private static BigInteger little(byte[] bytes){byte[] reversed=new byte[bytes.length];for(int i=0;i<bytes.length;i++)reversed[bytes.length-i-1]=bytes[i];return new BigInteger(1,reversed);}
    private static BigInteger carrier(Map<String,Object> piece,Map<String,BigInteger> registers,byte[] stack){
        var loc=Json.object(piece.get("location"));
        if("REGISTER".equals(loc.get("kind"))){same("GP",loc.get("bank"),"Actual copy pointer register class differs");same("0",loc.get("bit_low"),"Actual copy pointer offset differs");BigInteger value=registers.get(Json.text(loc.get("register_id")));need(value!=null&&value.signum()>=0&&value.bitLength()<=64,"Actual copy pointer register missing");return value;}
        same("STACK",loc.get("kind"),"Actual copy pointer carrier differs");same("CALL_SP",loc.get("base"),"Actual copy pointer stack base differs");int offset=Math.toIntExact(n(loc.get("offset_bytes")));need(offset>=0&&offset<=stack.length-8,"Actual copy pointer stack carrier out of range");return little(Arrays.copyOfRange(stack,offset,offset+8));
    }
    private static byte[] words(String kind,long... words){var g=R8NativeSidecars.geometry(kind);need(words.length==g.fields().size(),"Actual copy record geometry differs");ByteBuffer result=ByteBuffer.allocate(g.stride()).order(ByteOrder.LITTLE_ENDIAN);for(long value:words)result.putLong(value);return result.array();}
    private static void put(byte[] row,String kind,String field,long value){int offset=R8NativeSidecars.geometry(kind).fields().stream().filter(f->f.name().equals(field)).findFirst().orElseThrow().offset();ByteBuffer.wrap(row).order(ByteOrder.LITTLE_ENDIAN).putLong(offset,value);}
}
