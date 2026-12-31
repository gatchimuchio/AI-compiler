package aic;

import aic.R8GuardChannel.Ref;
import aic.R8NativeFrameAdmission.Root;
import aic.R8NativeLedgerBootstrap.Allocation;
import aic.R8NativeLedgerBootstrap.Claim;
import aic.R8NativeLedgerBootstrap.ClaimState;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.Binding;
import aic.R8ProtectedNativeManagedPlan.Worker;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.function.Supplier;

/** Prepare the actual protected DP12 worker/actor/current-occurrence and outcome roots before RuntimeContext publication. */
final class R8NativeRuntimeTablesBootstrap {
    private static final String WC=R8NativeActorLowering.WORKER_CONTEXT,W=R8NativeActorLowering.WORKER,A=R8NativeActorLowering.ACTOR,
            O=R8NativeActorLowering.BINDING,D=R8NativeActorLowering.OUTCOMES,R=R8NativeActorLowering.OUTCOME;
    private static final String STEP="StepOccurrenceRecord";
    private static final BigInteger MAX_U64=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

    record Sources(R8LegalIR.Result legal,R8NativeActorLowering.Catalog catalog,Ref semanticSiteCatalog,Ref runtimeProfile,Ref serviceRegistry,Ref actualGuardContract,R8NativeStartupSources.Retained retained){
        Sources(R8LegalIR.Result legal,R8NativeActorLowering.Catalog catalog,Ref semanticSiteCatalog,Ref runtimeProfile,Ref serviceRegistry,Ref actualGuardContract){this(legal,catalog,semanticSiteCatalog,runtimeProfile,serviceRegistry,actualGuardContract,null);}
        Sources(R8NativeStartupSources.Retained retained,Ref runtimeProfile,Ref serviceRegistry,Ref actualGuardContract){this(null,null,retained.catalog(),runtimeProfile,serviceRegistry,actualGuardContract,retained);}
        Sources{require(retained==null?legal!=null&&catalog!=null:legal==null&&catalog==null&&retained.catalog().equals(semanticSiteCatalog),"Actual runtime source population must select one resolved compilation lineage");for(Ref ref:List.of(semanticSiteCatalog,runtimeProfile,serviceRegistry,actualGuardContract))Objects.requireNonNull(ref);}
    }
    record Service(long sourceSite,R8ModuleResolver.ModuleKey module,String operationId,String serviceId,Ref actualPlan,Ref actualProvider,Ref actualGuard){
        Service{positive(sourceSite);Objects.requireNonNull(module);nonempty(operationId);nonempty(serviceId);for(Ref ref:List.of(actualPlan,actualProvider,actualGuard))Objects.requireNonNull(ref);}
    }
    enum EndpointKind { EFFECTS_SERVICES, GUARD }
    /** Native provider owns these already initialized typed roots. DP15 specifies their pointer slots, not a universal byte layout. */
    record Endpoint(EndpointKind kind,Region backing,Ref layout,Ref nativePublication,String sha256,List<Service> services){
        Endpoint{Objects.requireNonNull(kind);Objects.requireNonNull(backing);Objects.requireNonNull(layout);Objects.requireNonNull(nativePublication);digest(sha256);services=List.copyOf(services);}
    }
    /** Physical native process/thread and logical worker identities are separately established by controller. */
    record ContextBacking(Region region,String scopeKind,long scope,long scopeIdentity,long lifetime,long regionContract,long receiptId,Ref actualReceipt){
        ContextBacking{Objects.requireNonNull(region);require(region.bytes()==112&&Set.of("THREAD","MODULE","HEAP_OWNER").contains(scopeKind),"Actual RuntimeContext registered subrange/scope differs");for(long n:new long[]{scope,scopeIdentity,lifetime,regionContract,receiptId})positive(n);Objects.requireNonNull(actualReceipt);}
    }
    record WorkerSeed(Worker worker,int ordinal,Region workerContext,ContextBacking context,long workerScope,long lifetime,long nativeThreadIdentity,
                      long admissionEvidenceId,long lifetimeEvidenceId,int currentActorOrdinal,long currentActor,long currentActorGeneration,
                      R8ActorLedger.ActorRecord physicalProcess,Ref nativeThreadObservation,Ref workerAdmission){
        WorkerSeed{Objects.requireNonNull(worker);require(ordinal>=0&&currentActorOrdinal>=0&&workerContext.bytes()==stride(WC),"Invalid admitted worker registry ordinal/context");Objects.requireNonNull(context);for(long n:new long[]{workerScope,lifetime,nativeThreadIdentity,admissionEvidenceId,lifetimeEvidenceId,currentActor,currentActorGeneration})positive(n);Objects.requireNonNull(physicalProcess);Objects.requireNonNull(nativeThreadObservation);Objects.requireNonNull(workerAdmission);}
    }
    record Slot(long id,Ref reservation){Slot{positive(id);Objects.requireNonNull(reservation);}}
    record ActorSeed(int ordinal,long actor,long generation,Worker owner,long scope,long lifecycleEvidenceId,Ref lifecycleObservation,Region occurrences,List<Slot> slots){
        ActorSeed{require(ordinal>=0,"Invalid admitted actor registry ordinal");for(long n:new long[]{actor,generation,scope,lifecycleEvidenceId})positive(n);Objects.requireNonNull(owner);Objects.requireNonNull(lifecycleObservation);Objects.requireNonNull(occurrences);slots=List.copyOf(slots);require(!slots.isEmpty()&&occurrences.bytes()==Math.multiplyExact((long)slots.size(),stride(O)),"Actual protected occurrence extent differs");}
    }
    enum RingMode { NEW_SHARED_RUN, ATTACH_KNOWN_SHARED_RUN }
    record OutcomeRing(RingMode mode,Region directory,Region rows,int capacity,long drainAuthority,Ref actualDrainAdmission,Ref existingPublication){
        OutcomeRing{Objects.requireNonNull(mode);Objects.requireNonNull(directory);Objects.requireNonNull(rows);require(directory.bytes()==stride(D)&&capacity>0&&(capacity&(capacity-1))==0&&rows.bytes()==Math.multiplyExact((long)capacity,stride(R)),"Actual outcome ring geometry differs");positive(drainAuthority);Objects.requireNonNull(actualDrainAdmission);require((mode==RingMode.NEW_SHARED_RUN)==(existingPublication==null),"Actual shared outcome ring publication mode differs");}
    }
    record Admission(Ref reserveReceipt,Ref actualAdmission,Ref actualHeapAccounting,Ref actualLedgerObservation,long nextIdentity,long admittedHeapUsed,
                     Region workers,int workerCapacity,Region actors,int actorCapacity,List<WorkerSeed> activeWorkers,List<ActorSeed> activeActors,
                     OutcomeRing outcomes,Endpoint services,Endpoint guard){
        Admission{for(Ref ref:List.of(reserveReceipt,actualAdmission,actualHeapAccounting,actualLedgerObservation))Objects.requireNonNull(ref);positive(nextIdentity);require(admittedHeapUsed>=0&&workerCapacity>0&&actorCapacity>0,"Invalid actual runtime-root backing grant");Objects.requireNonNull(workers);Objects.requireNonNull(actors);activeWorkers=List.copyOf(activeWorkers);activeActors=List.copyOf(activeActors);Objects.requireNonNull(outcomes);Objects.requireNonNull(services);Objects.requireNonNull(guard);}
    }
    /** Actual loader handoff for each real worker, no captured target addresses embedded into compiled code. */
    record WorkerRoot(Worker worker,long actor,long actorGeneration,BigInteger context,BigInteger actors,BigInteger services,BigInteger outcomes,BigInteger guard,
                      BigInteger memoryDirectory,BigInteger ledger,ContextBacking registeredContext,long observationId,Ref actualObservation){
        WorkerRoot{Objects.requireNonNull(worker);positive(actor);positive(actorGeneration);positive(observationId);for(BigInteger pointer:List.of(context,actors,services,outcomes,guard,memoryDirectory,ledger))address(pointer);Objects.requireNonNull(registeredContext);Objects.requireNonNull(actualObservation);}
    }
    record Publication(Ref reservation,Ref started,Ref observed,Ref runtimeProfile,Ref semanticSiteCatalog,String sharedOutcomeMapping,String sharedOutcomeRowsMapping,Map<Worker,WorkerRoot> roots){
        Publication{for(Ref ref:List.of(reservation,started,observed,runtimeProfile,semanticSiteCatalog))Objects.requireNonNull(ref);nonempty(sharedOutcomeMapping);nonempty(sharedOutcomeRowsMapping);roots=Map.copyOf(roots);}
    }
    record Result(Admission admission,Publication publication){Result{Objects.requireNonNull(admission);Objects.requireNonNull(publication);}}

    /** Physical mappings, native identities, immutable site/service evidence and opaque provider roots must come from the installed guarded controller. */
    interface Controller extends R8NativeSidecars.Authority {
        Admission prepare(Binding binding,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,Sources sources)throws R8ExecutionGuard.GuardFailure;
        void verifyAdmission(Binding binding,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,Sources sources,Admission actual)throws R8ExecutionGuard.GuardFailure;
        byte[] evidence(Ref actual)throws R8ExecutionGuard.GuardFailure;
        void verifyWorker(Binding binding,WorkerSeed worker,R8NativeLedgerBootstrap.Frame ledgerRow)throws R8ExecutionGuard.GuardFailure;
        void verifyActor(Binding binding,ActorSeed actor)throws R8ExecutionGuard.GuardFailure;
        /** Validate installed native provider-specific typed layout, identity, scope, and actual service/effect/guard admission. */
        void verifyEndpoint(Binding binding,Sources sources,Endpoint endpoint)throws R8ExecutionGuard.GuardFailure;
        /** Actual coherent local view of the previously published shared history; map/base identity, drain and retention proof cannot be inferred from header geometry. */
        void verifyExistingOutcome(Binding binding,OutcomeRing ring)throws R8ExecutionGuard.GuardFailure;
        Claim claim(Binding binding,Admission actual)throws R8ExecutionGuard.GuardFailure;
        void verifyClaim(Binding binding,Admission actual,Claim claim)throws R8ExecutionGuard.GuardFailure;
        byte[] read(Admission actual,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure;
        void write(Admission actual,Claim started,Region region,long offset,byte[] bytes)throws R8ExecutionGuard.GuardFailure;
        void fence(Admission actual,Claim started)throws R8ExecutionGuard.GuardFailure;
        Publication publish(Binding binding,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,Sources sources,Admission actual,Claim started)throws R8ExecutionGuard.GuardFailure;
        void verifyPublication(Binding binding,Admission actual,Claim started,Publication actualPublication)throws R8ExecutionGuard.GuardFailure;
        void cancelUnstarted(Binding binding,Admission actual,Claim refusal)throws R8ExecutionGuard.GuardFailure;
        void holdUnknown(Binding binding,Admission actual,Claim possibleStart)throws R8ExecutionGuard.GuardFailure;
    }
    private R8NativeRuntimeTablesBootstrap(){}

    static Result initialize(Binding binding,R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory,Sources sources,Controller controller,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Objects.requireNonNull(binding);Objects.requireNonNull(ledger);Objects.requireNonNull(memory);Objects.requireNonNull(sources);Objects.requireNonNull(controller);check.check();
        verifySources(binding,sources,controller);
        Admission actual;
        try{actual=Objects.requireNonNull(controller.prepare(binding,ledger,memory,sources));}
        catch(RuntimeException failure){throw unavailable("Actual native runtime-root preparation unresolved",true,failure);}
        Claim started=null;boolean attempted=false,unstarted=false;
        try{
            controller.verifyAdmission(binding,ledger,memory,sources,actual);validate(binding,ledger,memory,sources,actual,controller,check);
            attempted=true;started=Objects.requireNonNull(controller.claim(binding,actual));controller.verifyClaim(binding,actual,started);
            require(started.reservation().equals(actual.reserveReceipt()),"Actual runtime-root START lineage differs");
            if(started.state()==ClaimState.PROVED_UNSTARTED){unstarted=true;throw unavailable("Actual runtime-root publication proved unstarted",false,null);}
            if(started.state()!=ClaimState.STARTED)throw unavailable("Actual runtime-root START unresolved",true,null);
            for(Region region:fresh(actual))zero(controller,actual,region,0,region.bytes(),check);
            Map<Region,Map<Long,byte[]>> rows=images(binding,ledger,memory,actual,controller);
            for(var region:rows.entrySet())for(var row:region.getValue().entrySet()){
                check.check();boolean header=header(actual,region.getKey());byte[] exact=row.getValue();long offset=row.getKey();
                if(header)controller.write(actual,started,region.getKey(),offset+8,Arrays.copyOfRange(exact,8,exact.length));
                else controller.write(actual,started,region.getKey(),offset,exact);
            }
            controller.fence(actual,started);
            for(var region:rows.entrySet())if(header(actual,region.getKey()))for(var row:region.getValue().entrySet())controller.write(actual,started,region.getKey(),row.getKey(),Arrays.copyOf(row.getValue(),8));
            controller.fence(actual,started);
            for(var region:rows.entrySet())verifyRows(controller,actual,region.getKey(),region.getValue(),check);
            for(WorkerSeed worker:actual.activeWorkers())zero(controller,actual,worker.context().region(),0,112,check); // RuntimeContext itself remains unpublished until generated initialization.
            if(actual.outcomes().mode()==RingMode.NEW_SHARED_RUN)zero(controller,actual,actual.outcomes().rows(),0,actual.outcomes().rows().bytes(),check);
            else verifyAttachedRing(binding,actual,controller);
            verifyEndpointBytes(binding,sources,actual,actual.services(),controller,check);verifyEndpointBytes(binding,sources,actual,actual.guard(),controller,check);
            Publication publication=Objects.requireNonNull(controller.publish(binding,ledger,memory,sources,actual,started));controller.verifyPublication(binding,actual,started,publication);
            verifyPublication(ledger,memory,sources,actual,started,publication);evidence(controller,publication.observed());for(WorkerRoot root:publication.roots().values())evidence(controller,root.actualObservation());return new Result(actual,publication);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){
            if(!attempted||unstarted){
                try{controller.cancelUnstarted(binding,actual,unstarted?started:null);}
                catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){failure.addSuppressed(hold);throw held(controller,binding,actual,started,failure);}
                if(failure instanceof R8ExecutionGuard.GuardFailure g)throw g;throw unavailable("Native runtime-root preparation rejected before START",false,failure);
            }
            throw held(controller,binding,actual,started,failure);
        }
    }
    private static void verifySources(Binding binding,Sources sources,Controller controller)throws R8ExecutionGuard.GuardFailure{
        if(sources.retained()!=null){
            var retained=sources.retained();Map<String,Object> actual=Json.object(Json.parse(evidence(controller,retained.catalog())));
            require("NativeSemanticSiteCatalog".equals(actual.get("kind"))&&retained.graph().wire().equals(guardRef(actual.get("resolved_graph_ref")).wire()),"Actual retained semantic catalog scope differs");
            evidence(controller,retained.registry());evidence(controller,retained.graph());
            for(var module:retained.modules()){
                Map<String,Object> source=Json.object(Json.parse(evidence(controller,module.source())));
                require("NATIVE_RUNTIME_STARTUP_COMPILE_SOURCE".equals(source.get("kind"))&&retained.catalog().equals(module.inputs().get("semantic_site_catalog_ref"))&&sources.runtimeProfile().equals(module.inputs().get("runtime_profile_ref"))&&sources.actualGuardContract().equals(module.inputs().get("guard_ref")),"Actual retained runtime source contract differs");
                require(binding.grant().target().id.equals(Json.object(Json.object(Json.parse(evidence(controller,module.legal()))).get("target_profile")).get("id")),"Actual retained legal target differs");
            }
            for(Ref ref:List.of(sources.runtimeProfile(),sources.serviceRegistry(),sources.actualGuardContract()))evidence(controller,ref);
            return;
        }
        var catalog=sources.catalog();
        require(catalog.resolved()!=null&&catalog.resolved().resolution().root().graph()==sources.legal().graph()
                &&catalog.legalizations().stream().anyMatch(legal->legal==sources.legal())
                &&catalog.legalizations().stream().allMatch(legal->legal.graph().target()==binding.grant().target()),"Actual runtime-root source resolved graph or target differs");
        Map<String,Object> actual=Json.object(Json.parse(evidence(controller,sources.semanticSiteCatalog())));
        require(actual.equals(new R8NativeActorLowering.Catalog(catalog.resolved(),catalog.legalizations()).wire())&&actual.equals(catalog.wire()),"Actual native resolved semantic site/diagnostic catalog differs");
        for(Ref ref:List.of(sources.runtimeProfile(),sources.serviceRegistry(),sources.actualGuardContract()))evidence(controller,ref);
    }
    private static void validate(Binding b,R8NativeLedgerBootstrap.Result l,R8NativeMemoryBootstrap.Result m,Sources s,Admission a,Controller c,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(a.workers().bytes()==Math.multiplyExact((long)a.workerCapacity(),stride(W))&&a.actors().bytes()==Math.multiplyExact((long)a.actorCapacity(),stride(A)),"Actual actor/worker table capacities differ");
        require(a.workerCapacity()<=b.grant().profile().cap("native_threads")&&!a.activeWorkers().isEmpty()&&!a.activeActors().isEmpty(),"Actual protected runtime has no admitted initial worker/actor population");
        require(m.publication().directoryAddress().equals(m.admission().directory().address())&&l.publication().ledgerAddress().equals(l.admission().ledger().address()),"Actual previous native bootstrap publication differs");
        var run=b.runtime();c.processIdentity(n(run.runtimeInstance()),n(m.admission().domainGeneration()),n(m.admission().processScope()));c.commonLedger(n(run.runtimeInstance()),n(run.ledgerId()),n(run.generation()),n(run.authorityId()));
        Map<Worker,R8NativeLedgerBootstrap.Frame> frames=new HashMap<>();l.admission().frames().forEach(f->frames.put(f.worker(),f));
        Map<Integer,ActorSeed> actors=new HashMap<>();Set<String> actorIds=new HashSet<>();Set<Long> slots=new HashSet<>();
        Set<Long> prior=new HashSet<>();l.admission().initialCounters().values().forEach(x->prior.add(x.id()));l.admission().denialSlots().forEach(x->prior.add(x.id()));
        Map<Worker,WorkerSeed> workers=new HashMap<>();Set<Integer> workerOrdinals=new HashSet<>();
        for(WorkerSeed w:a.activeWorkers()){
            check.check();require(workers.putIfAbsent(w.worker(),w)==null&&w.ordinal()<a.workerCapacity()&&workerOrdinals.add(w.ordinal()),"Actual duplicate/out-of-range worker ordinal/identity");
            R8NativeLedgerBootstrap.Frame frame=frames.get(w.worker());require(frame!=null&&frame.current()==0&&frame.unknown()==0,"Actual fresh worker lacks previously admitted initial depth/denial row");
            require(w.physicalProcess().admission().runId().equals(Json.text(b.plan().identity().get("run_id")))&&w.physicalProcess().admission().intent().domain()==R8ActorLedger.Domain.NATIVE&&w.physicalProcess().terminal()==null,"Actual worker process lacks live admitted native physical identity");
            c.verifyWorker(b,w,frame);evidence(c,w.workerAdmission());evidence(c,w.nativeThreadObservation());evidence(c,w.physicalProcess().priorAdmission());evidence(c,w.physicalProcess().birth().observation());evidence(c,w.context().actualReceipt());registeredContext(m,w);
        }
        for(ActorSeed actor:a.activeActors()){
            check.check();require(actor.ordinal()<a.actorCapacity()&&actors.putIfAbsent(actor.ordinal(),actor)==null&&actorIds.add(actor.actor()+"/"+actor.generation())&&workers.containsKey(actor.owner()),"Actual duplicate/out-of-range actor or unrelated worker");
            require(actor.slots().size()==b.grant().profile().cap("native_stack_depth"),"Actual reserved actor occurrence count differs from approved depth");
            for(Slot slot:actor.slots()){require(slot.id()<a.nextIdentity()&&!prior.contains(slot.id())&&slots.add(slot.id()),"Actual protected occurrence slot identity reused or outside admitted namespace");evidence(c,slot.reservation());}
            c.verifyActor(b,actor);evidence(c,actor.lifecycleObservation());
        }
        for(WorkerSeed w:a.activeWorkers()){
            ActorSeed actor=actors.get(w.currentActorOrdinal());var frame=frames.get(w.worker());require(actor!=null&&actor.actor()==w.currentActor()&&actor.generation()==w.currentActorGeneration()&&actor.owner().equals(w.worker())&&frame.reserved()<=actor.slots().size(),"Actual current worker/actor/frame registry association differs");
        }
        require(a.nextIdentity()>=l.admission().nextIdentity(),"Actual runtime allocation monotone identity boundary regressed");
        evidence(c,a.actualLedgerObservation());evidence(c,a.actualHeapAccounting());evidence(c,a.outcomes().actualDrainAdmission());
        require(a.services().kind()==EndpointKind.EFFECTS_SERVICES&&a.guard().kind()==EndpointKind.GUARD&&a.guard().services().isEmpty(),"Actual service/guard root roles differ");
        record ServiceSite(R8ModuleResolver.ModuleKey module,String operation,String service){}
        Map<Long,ServiceSite> expected=new LinkedHashMap<>();
        if(s.retained()!=null)for(var entry:s.retained().services().values())require(expected.putIfAbsent(entry.numericId(),new ServiceSite(entry.module(),entry.operation(),entry.service()))==null,"Duplicate actual retained service source site");
        else for(var entry:s.catalog().serviceEntries()){
            var operation=entry.operation();String service=R8ServiceRegistry.selected(operation.node());
            require(expected.putIfAbsent(entry.numericId(),new ServiceSite(entry.module(),operation.id(),service))==null,"Duplicate actual resolved service source site");
        }
        Map<Long,ServiceSite> installed=new LinkedHashMap<>();
        for(Service selected:a.services().services()){
            require(installed.putIfAbsent(selected.sourceSite(),new ServiceSite(selected.module(),selected.operationId(),selected.serviceId()))==null,"Duplicate admitted native service source site");
            for(Ref ref:List.of(selected.actualPlan(),selected.actualProvider(),selected.actualGuard()))evidence(c,ref);
        }
        require(expected.equals(installed),"Actual service provider population differs from the complete resolved legal operations");
        List<Region> previous=preexisting(l,m);List<Region> newRegions=new ArrayList<>(fresh(a));newRegions.add(a.services().backing());newRegions.add(a.guard().backing());
        if(a.outcomes().mode()==RingMode.ATTACH_KNOWN_SHARED_RUN){newRegions.add(a.outcomes().directory());newRegions.add(a.outcomes().rows());}
        validateCharges(b,a,previous,newRegions,c);
        if(a.outcomes().mode()==RingMode.ATTACH_KNOWN_SHARED_RUN)verifyAttachedRing(b,a,c);
        verifyEndpointBytes(b,s,a,a.services(),c,check);verifyEndpointBytes(b,s,a,a.guard(),c,check);
    }
    private static void registeredContext(R8NativeMemoryBootstrap.Result memory,WorkerSeed w){
        ContextBacking context=w.context();Allocation a=context.region().allocation();RecordImage allocation=row(memory,"AllocationHeader","allocation_id",a.allocation()),scope=row(memory,"OwnerScopeRecord","owner_scope_id",context.scope());
        require(allocation.word("generation").equals(n(a.generation()))&&allocation.word("kind").equals(n(R8NativeSidecars.enumCode("ENUM_ALLOCATION_KIND","HEAP")))&&allocation.word("state").equals(n(R8NativeSidecars.enumCode("ENUM_ALLOC_STATE","LIVE")))
                &&allocation.word("shared_mode").equals(n(R8NativeSidecars.enumCode("ENUM_SHARED_MODE","EXCLUSIVE")))&&allocation.word("owner_actor_id").equals(n(w.currentActor()))&&allocation.word("scope_id").equals(n(context.scope()))&&allocation.word("lifetime_id").equals(n(context.lifetime()))&&allocation.word("charge_id").equals(n(a.charge()))&&allocation.word("region_contract_id").equals(n(context.regionContract()))&&allocation.word("rights_mask").and(n(3)).equals(n(3)),"Actual RuntimeContext backing lacks exact registered allocation/ownership rights");
        BigInteger base=allocation.word("physical_base"),extent=allocation.word("size_bytes");require(base.compareTo(context.region().address())<=0&&base.add(extent).compareTo(end(context.region()))>=0,"Actual RuntimeContext exceeds registered allocation extent");
        require(scope.word("actor_id").equals(n(w.currentActor()))&&scope.word("scope_kind").equals(n(R8NativeSidecars.enumCode("ENUM_SCOPE_KIND",context.scopeKind())))&&scope.word("scope_identity").equals(n(context.scopeIdentity()))&&scope.word("lifetime_id").equals(n(context.lifetime())),"Actual RuntimeContext scope/lifetime registration differs");
    }
    private static RecordImage row(R8NativeMemoryBootstrap.Result memory,String kind,String identity,long id){
        List<RecordImage> rows=memory.admission().tables().stream().filter(t->t.geometry().id().equals(kind)).flatMap(t->t.initial().stream()).filter(r->r.word(identity).equals(n(id))).toList();require(rows.size()==1,"Actual prior protected root registration unavailable: "+kind);return rows.get(0);
    }
    private static void validateCharges(Binding b,Admission a,List<Region> previous,List<Region> current,Controller c){
        Map<Long,Allocation> charges=new HashMap<>();List<Allocation> distinct=new ArrayList<>();List<Region> seen=new ArrayList<>();List<Region> all=new ArrayList<>(previous);all.addAll(current);
        for(Region region:all){c.protectedExtent(region.address(),n(region.bytes()),8,n(region.charge()));for(Region prior:seen)require(region.address().compareTo(end(prior))>=0||prior.address().compareTo(end(region))>=0,"Overlapping protected runtime root subregions");seen.add(region);
            Allocation p=charges.putIfAbsent(region.charge(),region.allocation());if(p!=null){require(p.equals(region.allocation()),"Actual protected root charge points to another allocation");continue;}
            for(Allocation q:distinct)require(region.allocation().base().compareTo(q.base().add(n(q.mappedBytes())))>=0||q.base().compareTo(region.allocation().base().add(n(region.allocation().mappedBytes())))>=0,"Actual distinct protected allocations overlap");distinct.add(region.allocation());
        }
        long charged=0;for(Allocation allocation:distinct)charged=Math.addExact(charged,allocation.chargedBytes());
        require(charged<=a.admittedHeapUsed()&&a.admittedHeapUsed()<=b.grant().profile().cap("native_heap"),"Actual runtime-root physical backing not covered by protected heap accounting");
    }
    private static List<Region> preexisting(R8NativeLedgerBootstrap.Result ledger,R8NativeMemoryBootstrap.Result memory){List<Region> rows=new ArrayList<>();rows.add(ledger.admission().ledger());for(var table:List.of(ledger.admission().counters(),ledger.admission().depths(),ledger.admission().denials())){rows.add(table.descriptor());if(table.backing()!=null)rows.add(table.backing());}rows.add(memory.admission().directory());for(var table:memory.admission().tables())if(table.backing()!=null)rows.add(table.backing());return rows;}
    private static List<Region> fresh(Admission a){List<Region> regions=new ArrayList<>(List.of(a.workers(),a.actors()));for(WorkerSeed w:a.activeWorkers()){regions.add(w.workerContext());regions.add(w.context().region());}for(ActorSeed actor:a.activeActors())regions.add(actor.occurrences());if(a.outcomes().mode()==RingMode.NEW_SHARED_RUN){regions.add(a.outcomes().directory());regions.add(a.outcomes().rows());}return regions;}
    private static boolean header(Admission actual,Region region){return actual.activeWorkers().stream().anyMatch(w->w.workerContext().equals(region))||actual.outcomes().mode()==RingMode.NEW_SHARED_RUN&&actual.outcomes().directory().equals(region);}

    private static Map<Region,Map<Long,byte[]>> images(Binding b,R8NativeLedgerBootstrap.Result l,R8NativeMemoryBootstrap.Result m,Admission a,Controller c){
        Map<Region,Map<Long,byte[]>> rows=new LinkedHashMap<>();Map<Worker,R8NativeLedgerBootstrap.Frame> frames=new HashMap<>();l.admission().frames().forEach(f->frames.put(f.worker(),f));var run=b.runtime();
        for(WorkerSeed w:a.activeWorkers()){
            var f=frames.get(w.worker());put(rows,a.workers(),Math.multiplyExact((long)w.ordinal(),stride(W)),words(W,n(w.worker().id()),n(w.worker().generation()),n(3),n(m.admission().processScope()),n(w.lifetime()),n(w.nativeThreadIdentity()),n(w.admissionEvidenceId()),n(w.currentActorOrdinal()),n(w.currentActor()),n(w.currentActorGeneration()),n(f.denialOrdinal()),n(f.denialSlot()),n(f.ordinal()),n(a.workers().charge()),n(w.workerScope()),n(0)));
            put(rows,w.workerContext(),0,words(WC,magic("AICACT1\0"),n(1),n(stride(WC)),n(run.runtimeInstance()),n(run.ledgerId()),n(run.generation()),n(run.authorityId()),n(m.admission().processScope()),a.workers().address(),n(a.workerCapacity()),n(a.workers().bytes()),n(a.workers().charge()),a.actors().address(),n(a.actorCapacity()),n(a.actors().bytes()),n(a.actors().charge()),n(w.ordinal()),n(w.worker().id()),n(w.worker().generation()),n(w.lifetimeEvidenceId())));
        }
        for(ActorSeed actor:a.activeActors()){
            put(rows,a.actors(),Math.multiplyExact((long)actor.ordinal(),stride(A)),words(A,n(actor.actor()),n(actor.generation()),n(3),n(actor.owner().id()),n(actor.owner().generation()),n(actor.scope()),n(actor.lifecycleEvidenceId()),n(1),actor.occurrences().address(),n(actor.slots().size()),n(actor.occurrences().bytes()),n(actor.occurrences().charge()),n(a.actors().charge()),n(0)));
            for(int i=0;i<actor.slots().size();i++){
                Slot slot=actor.slots().get(i);Map<String,BigInteger> fields=new LinkedHashMap<>();BigInteger[] values={n(slot.id()),n(actor.owner().id()),n(actor.owner().generation()),n(0),n(0),n(0),n(0),n(0),n(0),n(R8NativeSidecars.enumCode("ENUM_EVENT_OBSERVATION","NOT_STARTED")),n(0),n(actor.occurrences().charge())};
                var shape=R8NativeSidecars.geometry(STEP);for(int field=0;field<values.length;field++)fields.put(shape.fields().get(field).name(),values[field]);
                byte[] prefix=R8NativeSidecars.encode(new RecordImage(shape,fields),c);ByteBuffer result=ByteBuffer.allocate(stride(O)).order(ByteOrder.LITTLE_ENDIAN);result.put(prefix).putLong(i+1L).putLong(actor.actor()).putLong(0).putLong(0);
                put(rows,actor.occurrences(),Math.multiplyExact((long)i,stride(O)),result.array());
            }
        }
        if(a.outcomes().mode()==RingMode.NEW_SHARED_RUN){OutcomeRing ring=a.outcomes();put(rows,ring.directory(),0,words(D,magic("AICOUT1\0"),n(1),n(stride(D)),n(run.runtimeInstance()),n(run.ledgerId()),n(run.generation()),n(run.authorityId()),ring.rows().address(),n(ring.capacity()),n(ring.rows().bytes()),n(ring.rows().charge()),n(1),n(0),n(0),n(ring.drainAuthority())));}
        return rows;
    }
    private static void verifyAttachedRing(Binding binding,Admission actual,Controller c)throws R8ExecutionGuard.GuardFailure{
        OutcomeRing ring=actual.outcomes();c.verifyExistingOutcome(binding,ring);byte[] header=read(c,actual,ring.directory(),0,stride(D));var run=binding.runtime();
        require(field(header,D,"magic").equals(magic("AICOUT1\0"))&&field(header,D,"version").equals(n(1))&&field(header,D,"header_bytes").equals(n(stride(D)))&&field(header,D,"runtime_instance").equals(n(run.runtimeInstance()))&&field(header,D,"run_ledger_identity").equals(n(run.ledgerId()))&&field(header,D,"ledger_generation").equals(n(run.generation()))&&field(header,D,"authority_id").equals(n(run.authorityId()))&&field(header,D,"base").equals(ring.rows().address())&&field(header,D,"capacity").equals(n(ring.capacity()))&&field(header,D,"extent").equals(n(ring.rows().bytes()))&&field(header,D,"charge_id").equals(n(ring.rows().charge()))&&field(header,D,"drain_authority_id").equals(n(ring.drainAuthority())),"Actual attached shared outcome ring header/mapping differs");
        BigInteger next=field(header,D,"next_sequence"),retained=field(header,D,"retained_through"),receipt=field(header,D,"retention_receipt_id");require(next.signum()>0&&retained.compareTo(next)<0&&next.subtract(BigInteger.ONE).subtract(retained).compareTo(n(ring.capacity()))<=0&&(retained.signum()==0)==(receipt.signum()==0),"Actual attached outcome ring retention boundary differs");
    }
    private static void verifyEndpointBytes(Binding b,Sources s,Admission a,Endpoint endpoint,Controller c,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        c.verifyEndpoint(b,s,endpoint);evidence(c,endpoint.layout());evidence(c,endpoint.nativePublication());MessageDigest hash=sha();
        for(long offset=0;offset<endpoint.backing().bytes();){check.check();int count=(int)Math.min(65536,endpoint.backing().bytes()-offset);hash.update(read(c,a,endpoint.backing(),offset,count));offset=Math.addExact(offset,count);}
        require(HexFormat.of().formatHex(hash.digest()).equals(endpoint.sha256()),"Actual initialized service/guard root readback digest differs");
    }
    private static void verifyPublication(R8NativeLedgerBootstrap.Result l,R8NativeMemoryBootstrap.Result m,Sources s,Admission a,Claim start,Publication p){
        require(p.reservation().equals(a.reserveReceipt())&&p.started().equals(start.evidence())&&!p.observed().equals(start.evidence())&&p.runtimeProfile().equals(s.runtimeProfile())&&p.semanticSiteCatalog().equals(s.semanticSiteCatalog())&&p.sharedOutcomeMapping().equals(a.outcomes().directory().allocation().mappingIdentity())&&p.sharedOutcomeRowsMapping().equals(a.outcomes().rows().allocation().mappingIdentity())&&p.roots().size()==a.activeWorkers().size(),"Actual runtime table publication lineage differs");
        Set<Long> observations=new HashSet<>();for(WorkerSeed w:a.activeWorkers()){
            WorkerRoot r=p.roots().get(w.worker());require(r!=null&&r.worker().equals(w.worker())&&r.actor()==w.currentActor()&&r.actorGeneration()==w.currentActorGeneration()&&r.context().equals(w.context().region().address())&&r.actors().equals(w.workerContext().address())&&r.services().equals(a.services().backing().address())&&r.outcomes().equals(a.outcomes().directory().address())&&r.guard().equals(a.guard().backing().address())&&r.memoryDirectory().equals(m.publication().directoryAddress())&&r.ledger().equals(l.publication().ledgerAddress())&&r.registeredContext().equals(w.context())&&observations.add(r.observationId()),"Actual worker RuntimeContext initialization material differs");
        }
    }

    /** The startup emitter must read the actual loader publication into native registers before initializing the TLS root. */
    record StartupMaterial(Root root,R8NativeFrameAdmission.Region context){StartupMaterial{Objects.requireNonNull(root);Objects.requireNonNull(context);}}
    interface StartupSource extends R8NativeRuntimeRoot.Authority {StartupMaterial initialization(R8WordBuilder b,R8NativeRuntimeRoot.Endpoint endpoint,R8NativeRuntimeRoot.WorkerSlot admitted,R8MachineIR.Label refused);}
    static Root emitInitialize(R8WordBuilder b,R8NativeRuntimeRoot.Endpoint endpoint,StartupSource source,Supplier<String> ids,R8MachineIR.Label refused){
        var slot=R8NativeRuntimeRoot.slot(b,endpoint,source,ids,refused);StartupMaterial actual=Objects.requireNonNull(source.initialization(b,endpoint,slot,refused));
        R8NativeRuntimeRoot.initialize(b,endpoint,slot,actual.root(),actual.context(),refused);return actual.root();
    }
    private static void put(Map<Region,Map<Long,byte[]>> rows,Region region,long offset,byte[] exact){require(offset>=0&&offset<=region.bytes()-exact.length&&rows.computeIfAbsent(region,key->new TreeMap<>()).putIfAbsent(offset,exact)==null,"Native runtime table write outside exact record/backing");}
    private static void verifyRows(Controller controller,Admission actual,Region region,Map<Long,byte[]> rows,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        long cursor=0;for(var row:rows.entrySet()){require(row.getKey()>=cursor,"Actual runtime-root table rows overlap");zero(controller,actual,region,cursor,row.getKey()-cursor,check);byte[] observed=read(controller,actual,region,row.getKey(),row.getValue().length);require(Arrays.equals(observed,row.getValue()),"Actual initialized runtime-root record readback differs");cursor=Math.addExact(row.getKey(),row.getValue().length);}zero(controller,actual,region,cursor,region.bytes()-cursor,check);
    }
    private static byte[] read(Controller c,Admission a,Region region,long offset,int bytes)throws R8ExecutionGuard.GuardFailure{require(offset>=0&&bytes>=0&&offset<=region.bytes()-bytes,"Actual runtime-root read exceeds admitted extent");byte[] observed=Objects.requireNonNull(c.read(a,region,offset,bytes));require(observed.length==bytes,"Actual runtime-root read extent differs");return observed;}
    private static void zero(Controller c,Admission a,Region region,long begin,long bytes,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{for(long offset=0;offset<bytes;){check.check();int count=(int)Math.min(65536,bytes-offset);for(byte value:read(c,a,region,Math.addExact(begin,offset),count))require(value==0,"Actual native runtime root backing is not fresh unused storage");offset+=count;}}
    private static byte[] evidence(Controller c,Ref ref)throws R8ExecutionGuard.GuardFailure{byte[] actual=Objects.requireNonNull(c.evidence(ref));require(actual.length==ref.sizeBytes()&&Archive.sha256(actual).equals(ref.sha256()),"Actual guarded runtime evidence identity/extent differs");return actual;}
    private static Ref guardRef(Object value){var r=R8EvidenceStore.ContentRef.read(value);return new Ref(r.artifactId(),r.sha256(),r.sizeBytes(),r.mediaType(),r.location());}
    private static byte[] words(String kind,BigInteger... values){require(values.length*8==stride(kind),"Frozen runtime root record geometry differs");ByteBuffer out=ByteBuffer.allocate(stride(kind)).order(ByteOrder.LITTLE_ENDIAN);for(BigInteger value:values){require(value.signum()>=0&&value.compareTo(MAX_U64)<=0,"Native unsigned root word out of range");out.putLong(value.longValue());}return out.array();}
    private static BigInteger field(byte[] exact,String kind,String name){long word=ByteBuffer.wrap(exact).order(ByteOrder.LITTLE_ENDIAN).getLong(Math.toIntExact(R8NativeActorLowering.offset(kind,name)));return new BigInteger(Long.toUnsignedString(word));}
    private static BigInteger magic(String value){return new BigInteger(Long.toUnsignedString(ByteBuffer.wrap(value.getBytes(StandardCharsets.US_ASCII)).order(ByteOrder.LITTLE_ENDIAN).getLong()));}
    private static int stride(String kind){return R8NativeActorLowering.stride(kind);}
    private static BigInteger n(long v){return BigInteger.valueOf(v);}
    private static BigInteger end(Region region){return region.address().add(n(region.bytes()));}
    private static MessageDigest sha(){try{return MessageDigest.getInstance("SHA-256");}catch(NoSuchAlgorithmException impossible){throw new IllegalStateException(impossible);}}
    private static void address(BigInteger p){require(p.signum()>0&&p.compareTo(MAX_U64)<=0&&p.and(n(7)).signum()==0,"Actual native protected pointer invalid");}
    private static void positive(long n){require(n>0,"Actual protected identity unavailable");}
    private static void nonempty(String text){require(text!=null&&!text.isBlank(),"Actual protected identity unavailable");}
    private static void digest(String sha){require(sha!=null&&sha.matches("[0-9a-f]{64}"),"Actual protected byte digest missing");}
    private static R8ExecutionGuard.GuardFailure held(Controller c,Binding b,Admission a,Claim possible,Throwable cause){try{c.holdUnknown(b,a,possible);}catch(RuntimeException|R8ExecutionGuard.GuardFailure hold){cause.addSuppressed(hold);}return unavailable("Actual native runtime-root initialization unresolved; preserve protected custody",true,cause);}
    private static R8ExecutionGuard.GuardFailure unavailable(String detail,boolean unknown,Throwable cause){var result=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",detail,unknown);if(cause!=null)result.addSuppressed(cause);return result;}
    private static void require(boolean condition,String detail){if(!condition)throw new AicException("E_ENFORCEMENT_UNAVAILABLE",detail);}
}
