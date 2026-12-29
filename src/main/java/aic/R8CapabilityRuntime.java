package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8LogicalValue.Protected;
import aic.R8LogicalValue.ProtectedIdentity;
import aic.R8ManagedMeter.Actor;
import aic.R8ManagedMeter.Step;
import aic.R8MemoryState.Scope;
import aic.R8MemoryState.ProtectedIssue;
import aic.R8TypedCore.Graph;
import aic.R8TypedCore.Type;
import aic.R8TypedCore.TypeKind;
import java.math.BigInteger;
import java.util.*;

/** Protected runtime capabilities. Type declarations identify rights classes; only actual admitted producers issue handles. */
final class R8CapabilityRuntime implements R8LogicalValue.IdentityAuthority {
    enum State { LIVE,IN_FLIGHT,PARTIAL_KNOWN,CLOSING,CLOSED,UNKNOWN }
    enum Disposition { KEEP_LIVE,PARTIAL_KNOWN,CLOSED,PROVED_UNSTARTED,UNKNOWN }
    enum Transfer { MOVE,SHARE }
    record Rights(String kind,String classId,Set<String> rights,String typeId) {
        Rights {rights=Set.copyOf(rights);}
    }
    record IssuePlan(String producerService,String resourceScopeId,ContentRef actualAuthority) {
        IssuePlan {text(producerService);text(resourceScopeId);Objects.requireNonNull(actualAuthority);}
    }
    record ActualHandle(String resourceId,String nativeIdentity,long generation,String nativeState,Set<String> actualRights,ContentRef observation) {
        ActualHandle {text(resourceId);text(nativeIdentity);text(nativeState);if(generation<=0)throw invalid("Actual resource generation required");actualRights=Set.copyOf(actualRights);Objects.requireNonNull(observation);}
    }
    record HandleSnapshot(Type type,long descriptorId,Rights rights,Scope holder,Scope owner,String resourceScopeId,String resourceId,
                          String nativeIdentity,long generation,String nativeState,State state,boolean owning,Long parentDescriptor,ContentRef actualObservation) {}
    record UseRequest(String operationId,String effectId,String serviceId,String requiredKind,Set<String> requiredRights,String resourceId,
                      boolean consumes,ContentRef actualScopeProof) {
        UseRequest {text(operationId);text(effectId);text(serviceId);text(requiredKind);requiredRights=Set.copyOf(requiredRights);if(resourceId!=null)text(resourceId);Objects.requireNonNull(actualScopeProof);if(requiredRights.isEmpty())throw invalid("Actual operation rights required");}
    }
    /** Mandatory trusted scope, lifetime, grant, producer, cleanup reservation and actual handle checks. */
    interface Authority {
        ContentRef authorizeIssue(Step step,Scope scope,Type type,Rights rights,IssuePlan plan);
        ContentRef authorizeEntry(Actor actor,R8ManagedMeter.Site site,Scope scope,Type type,Rights rights,IssuePlan plan);
        ContentRef confirmIssue(Scope scope,Type type,Rights rights,IssuePlan plan,ContentRef prepared,ActualHandle handle);
        ContentRef verifyCurrent(HandleSnapshot current);
        ContentRef authorizeUse(Step step,Scope scope,HandleSnapshot current,UseRequest request,R8Policy.EffectPermit permit);
        ContentRef confirmUse(HandleSnapshot before,UseRequest request,Disposition disposition,String actualNativeState,ContentRef actualTerminal);
        ContentRef authorizeTransfer(Step source,Scope recipient,HandleSnapshot current,Rights narrowed,Transfer mode,ContentRef actualTransferPlan);
        ContentRef authorizeSupervisorTransfer(Scope source,Scope recipient,HandleSnapshot current,ContentRef terminalObservation,ContentRef actualTransferPlan);
        ContentRef confirmTransfer(HandleSnapshot current,Scope recipient,Rights narrowed,Transfer mode,ContentRef admitted,ContentRef actualHandoff);
        ContentRef proveTransferUnused(HandleSnapshot current,Scope recipient,Rights narrowed,Transfer mode,ContentRef admitted,ContentRef actualUnused);
        ContentRef confirmBorrowRelease(Step step,Scope holder,HandleSnapshot current,ContentRef actualRelease);
        ContentRef proveUnused(IssuePlan plan,ContentRef prepared,ContentRef actualUnused);
    }
    private static final class Resource {
        final String scopeId,resourceId,nativeIdentity;final long generation,stableIdentity;Scope owner;String nativeState;ContentRef observation;
        State state=State.LIVE;final Set<Long> handles=new LinkedHashSet<>();final Set<Use> active=new LinkedHashSet<>();
        Resource(String scopeId,Scope owner,ActualHandle actual,long stableIdentity){this.scopeId=scopeId;this.owner=owner;this.stableIdentity=stableIdentity;resourceId=actual.resourceId();nativeIdentity=actual.nativeIdentity();generation=actual.generation();nativeState=actual.nativeState();observation=actual.observation();}
    }
    private static final class Entry {
        final Type type;final Rights rights;final Scope holder;final boolean owning;final Long parent;final Resource resource;final ProtectedIdentity identity;
        Protected value;State state=State.LIVE;
        Entry(Type type,Rights rights,Scope holder,boolean owning,Long parent,Resource resource,ProtectedIdentity identity){this.type=type;this.rights=rights;this.holder=holder;this.owning=owning;this.parent=parent;this.resource=resource;this.identity=identity;}
        long id(){return identity.descriptorId().longValueExact();}
        HandleSnapshot snapshot(){return new HandleSnapshot(type,id(),rights,holder,resource.owner,resource.scopeId,resource.resourceId,resource.nativeIdentity,resource.generation,
                resource.nativeState,resource.state==State.UNKNOWN?State.UNKNOWN:state,owning,parent,resource.observation);}
    }
    static final class PendingIssue {
        private final R8CapabilityRuntime owner;private final ProtectedIssue issue;private final Scope scope;private final Rights rights;private final IssuePlan plan;private final ContentRef admitted;
        private boolean settled;
        private PendingIssue(R8CapabilityRuntime owner,ProtectedIssue issue,Scope scope,Rights rights,IssuePlan plan,ContentRef admitted){this.owner=owner;this.issue=issue;this.scope=scope;this.rights=rights;this.plan=plan;this.admitted=admitted;}
        ContentRef admission(){return admitted;}Type type(){return issue.type();}
    }
    static final class Use {
        private final R8CapabilityRuntime owner;private final Step step;private final Entry entry;private final UseRequest request;
        private final HandleSnapshot before;private final ContentRef admitted;private boolean settled;
        private Use(R8CapabilityRuntime owner,Step step,Entry entry,UseRequest request,HandleSnapshot before,ContentRef admitted){
            this.owner=owner;this.step=step;this.entry=entry;this.request=request;this.before=before;this.admitted=admitted;
        }
        HandleSnapshot snapshot(){return before;}ContentRef admission(){return admitted;}UseRequest request(){return request;}
        Step step(){return step;}
    }
    static final class PendingTransfer {
        private final R8CapabilityRuntime owner;private final Entry source;private final Scope recipient;private final Rights narrowed;
        private final Transfer mode;private final ProtectedIssue issue;private final HandleSnapshot before;private final ContentRef admitted;
        private boolean settled;private Protected published;
        private PendingTransfer(R8CapabilityRuntime owner,Entry source,Scope recipient,Rights narrowed,Transfer mode,ProtectedIssue issue,HandleSnapshot before,ContentRef admitted){
            this.owner=owner;this.source=source;this.recipient=recipient;this.narrowed=narrowed;this.mode=mode;this.issue=issue;this.before=before;this.admitted=admitted;
        }
        ContentRef admission(){return admitted;}
    }
    private final Graph graph;private final R8MemoryState memory;private final R8EvidenceStore store;private final R8Policy.Grant grant;private final Authority authority;
    private final Map<Long,Entry> entries=new LinkedHashMap<>();private final Map<String,Resource> resources=new LinkedHashMap<>();
    private final Map<Long,ProtectedIdentity> pending=new LinkedHashMap<>();private boolean poisoned;
    R8CapabilityRuntime(Graph graph,R8MemoryState memory,R8EvidenceStore store,R8Policy.Grant grant,Authority authority){
        this.graph=Objects.requireNonNull(graph);this.memory=Objects.requireNonNull(memory);this.store=Objects.requireNonNull(store);
        this.grant=Objects.requireNonNull(grant);this.authority=Objects.requireNonNull(authority);
        if(graph.target()!=grant.target()||!store.identity().taskId().equals(grant.taskId())||store.identity().revision()!=grant.revision())throw invalid("Capability runtime grant/run/graph mismatch");
    }
    Rights rights(Type type){
        if(type==null||graph.type(type.id())!=type||type.kind()!=TypeKind.CAPABILITY_HANDLE)throw invalid("Exact capability TypeId required");
        R8ServiceRegistry.Capability c=R8ServiceRegistry.capability(type);
        return new Rights(c.kind(),c.rightsClass(),c.rights(),c.typeId());
    }
    PendingIssue reserveIssue(Step step,Scope scope,Type type,IssuePlan plan){
        Objects.requireNonNull(step);if(!step.actor.equals(scope.actor()))throw invalid("Actual issue actor differs");
        grant.require(R8Policy.Action.EXECUTE);Rights rights=rights(type);checkProducer(rights);proof(plan.actualAuthority());
        ContentRef admitted=proof(authority.authorizeIssue(step,scope,type,rights,plan));
        synchronized(this){open();return new PendingIssue(this,memory.reserveProtectedIdentity(step,scope,type,false),scope,rights,plan,admitted);}
    }
    PendingIssue reserveEntryIssue(Actor actor,R8ManagedMeter.Site site,Scope scope,Type type,IssuePlan plan){
        grant.require(R8Policy.Action.EXECUTE);Rights rights=rights(type);checkProducer(rights);proof(plan.actualAuthority());
        ContentRef admitted=proof(authority.authorizeEntry(actor,site,scope,type,rights,plan));
        synchronized(this){open();return new PendingIssue(this,memory.reserveEntryProtectedIdentity(actor,site,scope,type),scope,rights,plan,admitted);}
    }
    private static void checkProducer(Rights rights){if(rights.kind().equals("CLEANUP_ENTRY"))throw invalid("Cleanup control uses DP09 internal registry, not service capability");
    }
    synchronized Protected publishIssue(PendingIssue pendingIssue,ActualHandle actual){
        requireIssue(pendingIssue);proof(actual.observation());
        if(!actual.actualRights().equals(pendingIssue.rights.rights()))throw invalid("Actual returned handle rights differ from exact nominal class");
        ContentRef observed=proof(authority.confirmIssue(pendingIssue.scope,pendingIssue.issue.type(),pendingIssue.rights,pendingIssue.plan,pendingIssue.admitted,actual));
        String key=resourceKey(actual);if(resources.containsKey(key))throw invalid("Actual resource generation already has an owning handle");
        Resource resource=new Resource(pendingIssue.plan.resourceScopeId(),pendingIssue.scope,actual,pendingIssue.issue.id());resource.observation=observed;
        resources.put(key,resource);
        try{Protected value=publish(pendingIssue.issue,pendingIssue.scope,pendingIssue.rights,resource,true,null,observed);pendingIssue.settled=true;return value;}
        catch(RuntimeException|OutOfMemoryError e){resource.state=State.UNKNOWN;pendingIssue.settled=true;poisoned=true;throw e;}
    }
    synchronized void cancelIssue(PendingIssue pendingIssue,ContentRef actualUnused){
        requireIssue(pendingIssue);proof(actualUnused);ContentRef observed=proof(authority.proveUnused(pendingIssue.plan,pendingIssue.admitted,actualUnused));
        memory.cancelProtectedIssue(pendingIssue.issue,observed);pendingIssue.settled=true;
    }
    synchronized void unknownIssue(PendingIssue pendingIssue,ContentRef actualUnknown){
        requireIssue(pendingIssue);proof(actualUnknown);memory.unknownProtectedIssue(pendingIssue.issue,actualUnknown.artifactId());pendingIssue.settled=true;
    }
    private void requireIssue(PendingIssue p){open();if(p==null||p.owner!=this||p.settled)throw invalid("Missing current protected capability issue");}
    private Protected publish(ProtectedIssue issue,Scope scope,Rights rights,Resource resource,boolean owning,Long parent,ContentRef observed){
        long id=issue.id();ProtectedIdentity identity=new ProtectedIdentity(store.identity().runId(),BigInteger.valueOf(id),"cap-resource-"+resource.stableIdentity,
                BigInteger.valueOf(resource.generation),null,null,Long.toString(scope.actor().actorId()),null,null,observed);
        Entry entry=new Entry(issue.type(),rights,scope,owning,parent,resource,identity);
        pending.put(id,identity);
        try{Protected value=memory.publishProtectedIdentity(issue,identity,this,observed);entry.value=value;entries.put(id,entry);resource.handles.add(id);return value;}
        finally{pending.remove(id);}
    }
    synchronized HandleSnapshot snapshot(Protected handle){return entry(handle,true).snapshot();}
    synchronized Use reserveUse(Step step,Scope scope,Protected handle,UseRequest request){
        open();Objects.requireNonNull(step);if(!step.actor.equals(scope.actor()))throw invalid("Actual original use actor differs");
        Entry entry=entry(handle,true);if(!entry.holder.equals(scope))throw denied("Capability belongs to another live scope");
        Rights rights=entry.rights;
        if(!(request.requiredKind().equals(rights.kind())||request.requiredKind().equals("FILE_OR_STREAM")&&Set.of("FILE","STREAM").contains(rights.kind()))
                ||!rights.rights().containsAll(request.requiredRights()))throw denied("Capability kind or exact rights class insufficient");
        if(request.consumes()&&(!entry.owning||entry.resource.handles.size()!=1||!entry.resource.active.isEmpty()))throw denied("Retirement requires exclusive quiescent owner");
        R8Policy.EffectPermit permit=grant.requireEffect(request.effectId(),request.serviceId(),request.operationId(),request.resourceId());
        proof(request.actualScopeProof());HandleSnapshot before=entry.snapshot();
        ContentRef admitted=proof(authority.authorizeUse(step,scope,before,request,permit));
        Use use=new Use(this,step,entry,request,before,admitted);entry.state=request.consumes()?State.CLOSING:State.IN_FLIGHT;entry.resource.active.add(use);
        return use;
    }
    synchronized void settle(Use use,Disposition disposition,String actualNativeState,ContentRef terminal){
        requireUse(use);Objects.requireNonNull(disposition);proof(terminal);Entry entry=use.entry;Resource resource=entry.resource;
        if(disposition==Disposition.UNKNOWN){freeze(use,terminal);return;}
        if(disposition==Disposition.CLOSED&&(!use.request.consumes()||!entry.owning||resource.handles.size()!=1||resource.active.size()!=1))
            throw invalid("Observed close conflicts with actual reserved owning retirement");
        if(disposition!=Disposition.PROVED_UNSTARTED)text(actualNativeState);
        ContentRef actual;
        try{actual=proof(authority.confirmUse(use.before,use.request,disposition,actualNativeState,terminal));}
        catch(RuntimeException e){freeze(use,terminal);throw e;}
        resource.active.remove(use);use.settled=true;resource.observation=actual;
        if(disposition==Disposition.PROVED_UNSTARTED){entry.state=use.before.state();return;}
        resource.nativeState=actualNativeState;
        if(disposition==Disposition.CLOSED){
            entry.state=State.CLOSED;resource.state=State.CLOSED;resource.handles.remove(entry.id());
            try{memory.retireDelegatedIdentity(entry.value,this,actual);}
            catch(RuntimeException e){entry.state=State.UNKNOWN;resource.state=State.UNKNOWN;throw e;}
        }else {entry.state=disposition==Disposition.PARTIAL_KNOWN?State.PARTIAL_KNOWN:State.LIVE;if(resource.state!=State.UNKNOWN)resource.state=entry.state;}
    }
    synchronized void unknownUse(Use use,ContentRef actualUnknown){
        requireUse(use);proof(actualUnknown);freeze(use,actualUnknown);
    }
    private void freeze(Use use,ContentRef actualUnknown){
        use.settled=true;use.entry.resource.state=State.UNKNOWN;use.entry.resource.observation=actualUnknown;
        for(long id:use.entry.resource.handles){Entry dependant=entries.get(id);if(dependant!=null)dependant.state=State.UNKNOWN;}
    }
    synchronized boolean pending(Use use){return use!=null&&use.owner==this&&!use.settled&&use.entry.resource.active.contains(use);}
    private void requireUse(Use use){if(!pending(use))throw invalid("Missing or already settled capability use");}
    synchronized PendingTransfer reserveTransfer(Step source,Scope recipient,Protected original,Type narrowedType,Transfer mode,ContentRef actualTransferPlan){
        open();Objects.requireNonNull(source);Objects.requireNonNull(recipient);Entry old=entry(original,true);Rights narrowed=rights(narrowedType);
        if((!source.actor.equals(old.holder.actor())&&!source.actor.equals(recipient.actor()))||!narrowed.kind().equals(old.rights.kind())||!old.rights.rights().containsAll(narrowed.rights()))
            throw denied("Capability transfer cannot expand rights or substitute actors");
        if(mode==Transfer.MOVE&&(!old.owning||old.resource.handles.size()!=1||!old.resource.active.isEmpty()))
            throw denied("Owning transfer requires exclusive quiescent capability");
        proof(actualTransferPlan);HandleSnapshot before=old.snapshot();
        ContentRef admitted=proof(authority.authorizeTransfer(source,recipient,before,narrowed,mode,actualTransferPlan));
        ProtectedIssue issue=memory.reserveHandoffProtectedIdentity(source,recipient,narrowedType,admitted);
        old.state=State.IN_FLIGHT;return new PendingTransfer(this,old,recipient,narrowed,mode,issue,before,admitted);
    }
    synchronized PendingTransfer reserveSupervisorTransfer(R8ActorRuntime.SupervisorCapabilityAdmission context){
        open();Objects.requireNonNull(context);Scope source=context.source(),recipient=context.recipient();Entry old=entry(context.original(),true);
        if(!source.equals(old.holder)||!source.equals(old.resource.owner)||recipient.kind()!=R8MemoryState.ScopeKind.HEAP_OWNER||recipient.actor().equals(source.actor())||!old.owning||old.resource.handles.size()!=1||!old.resource.active.isEmpty())throw denied("Actual distinct supervisor transfer requires exclusive quiescent capability");
        proof(context.observation());proof(context.plan());HandleSnapshot before=old.snapshot();
        ContentRef admitted=proof(authority.authorizeSupervisorTransfer(source,recipient,before,context.observation(),context.plan()));
        ProtectedIssue issue=memory.reserveSupervisorProtectedIdentity(recipient,old.type,context.origin(),context.observation(),admitted);
        old.state=State.IN_FLIGHT;return new PendingTransfer(this,old,recipient,old.rights,Transfer.MOVE,issue,before,admitted);
    }
    synchronized Protected publishTransfer(PendingTransfer transfer,ContentRef actualHandoff){
        requireTransfer(transfer);proof(actualHandoff);
        Entry old=transfer.source;Scope recipient=transfer.recipient;Transfer mode=transfer.mode;Rights narrowed=transfer.narrowed;
        ContentRef observed;
        try{observed=proof(authority.confirmTransfer(transfer.before,recipient,narrowed,mode,transfer.admitted,actualHandoff));}
        catch(RuntimeException|OutOfMemoryError failure){try{holdUnknownTransfer(transfer,actualHandoff);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
        try{
            Protected value=publish(transfer.issue,recipient,narrowed,old.resource,mode==Transfer.MOVE,mode==Transfer.SHARE?old.id():null,observed);transfer.published=value;
            if(mode==Transfer.MOVE){old.state=State.CLOSED;old.resource.owner=recipient;old.resource.handles.remove(old.id());memory.retireDelegatedIdentity(old.value,this,observed);}
            else old.state=transfer.before.state();
            transfer.settled=true;return value;
        }catch(RuntimeException|OutOfMemoryError failure){try{holdUnknownTransfer(transfer,observed);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
    }
    synchronized boolean supervisorTransferSettled(PendingTransfer transfer){
        return transfer!=null&&transfer.owner==this&&transfer.settled&&transfer.source.resource.state!=State.UNKNOWN;
    }
    synchronized Protected supervisorTransferPublished(PendingTransfer transfer){
        if(transfer==null||transfer.owner!=this)throw invalid("Actual supervisor capability transfer required");return transfer.published;
    }
    synchronized void holdSupervisorTransfer(PendingTransfer transfer,ContentRef actual){
        if(transfer==null||transfer.owner!=this)throw invalid("Actual supervisor capability transfer required");proof(actual);
        if(!transfer.settled){unknownTransfer(transfer,actual);return;}
        if(transfer.published!=null)holdUnknownTransfer(transfer,actual);
    }
    private void holdUnknownTransfer(PendingTransfer transfer,ContentRef actual){
        Resource resource=transfer.source.resource;resource.state=State.UNKNOWN;resource.observation=actual;
        for(long id:resource.handles){Entry current=entries.get(id);if(current!=null)current.state=State.UNKNOWN;}
        try{if(!transfer.issue.settled())memory.unknownProtectedIssue(transfer.issue,actual.artifactId());}finally{transfer.settled=true;}
    }
    synchronized void unknownTransfer(PendingTransfer transfer,ContentRef actualUnknown){
        requireTransfer(transfer);proof(actualUnknown);holdUnknownTransfer(transfer,actualUnknown);
    }
    synchronized void cancelTransfer(PendingTransfer transfer,ContentRef actualUnused){
        requireTransfer(transfer);proof(actualUnused);
        try{
            ContentRef actual=proof(authority.proveTransferUnused(transfer.before,transfer.recipient,transfer.narrowed,transfer.mode,transfer.admitted,actualUnused));
            memory.cancelProtectedIssue(transfer.issue,actual);transfer.source.state=transfer.before.state();transfer.settled=true;
        }catch(RuntimeException|OutOfMemoryError failure){try{holdUnknownTransfer(transfer,actualUnused);}catch(RuntimeException uncertainty){failure.addSuppressed(uncertainty);}throw failure;}
    }
    private void requireTransfer(PendingTransfer transfer){if(transfer==null||transfer.owner!=this||transfer.settled||transfer.source.state!=State.IN_FLIGHT)throw invalid("Missing pending actual capability handoff");}
    synchronized void releaseBorrow(Step step,Scope scope,Protected borrowed,ContentRef actualRelease){
        Entry entry=entry(borrowed,true);if(!step.actor.equals(scope.actor())||!entry.holder.equals(scope)||entry.owning||entry.parent==null)
            throw denied("Exact nonowning lease release required");
        if(entry.resource.active.stream().anyMatch(u->u.entry==entry)||entries.values().stream().anyMatch(e->Objects.equals(e.parent,entry.id())&&e.state!=State.CLOSED))
            throw denied("Dependent capability uses or borrows still live");
        proof(actualRelease);ContentRef observed=proof(authority.confirmBorrowRelease(step,scope,entry.snapshot(),actualRelease));
        entry.state=State.CLOSED;entry.resource.handles.remove(entry.id());
        try{memory.retireDelegatedIdentity(entry.value,this,observed);}catch(RuntimeException failure){entry.state=State.UNKNOWN;entry.resource.state=State.UNKNOWN;throw failure;}
    }
    @Override public synchronized void verifyCurrent(Type type,ProtectedIdentity identity){
        open();if(identity==null||!identity.runId().equals(store.identity().runId()))throw denied("Foreign capability identity");
        long id=identity.descriptorId().longValueExact();if(identity.equals(pending.get(id)))return;
        Entry e=entries.get(id);if(e==null||e.type!=type||!e.identity.equals(identity)||!usable(e))throw denied("Actual capability generation/state unavailable");
        proof(authority.verifyCurrent(e.snapshot()));
    }
    private Entry entry(Protected actual,boolean requireUsable){
        if(actual==null)throw invalid("Missing protected capability");long id=actual.identity().descriptorId().longValueExact();
        Entry e=entries.get(id);if(e==null||e.value!=actual||e.type!=actual.type())throw denied("Foreign or stale capability identity");
        if(requireUsable){if(!usable(e))throw denied("Actual capability is in-flight, closed or unknown");proof(authority.verifyCurrent(e.snapshot()));}
        return e;
    }
    private static boolean usable(Entry e){return (e.state==State.LIVE||e.state==State.PARTIAL_KNOWN)&&e.resource.state!=State.UNKNOWN&&e.resource.state!=State.CLOSED;}
    private static String resourceKey(ActualHandle actual){return actual.nativeIdentity()+"\u0000"+actual.generation();}
    private ContentRef proof(ContentRef ref){if(ref==null||!ref.present())throw blocked("Actual capability authority/observation unavailable");store.verifyPresent(ref);return ref;}
    private void open(){if(poisoned)throw blocked("Protected capability registry has unresolved issuance");}
    private static void text(String value){if(value==null||value.isBlank()||value.indexOf('\0')>=0)throw invalid("Missing or invalid exact identity");}
    private static AicException invalid(String s){return new AicException("E_SCHEMA",s);}
    private static AicException denied(String s){return new AicException("E_PERMISSION",s);}
    private static AicException blocked(String s){return new AicException("E_ENFORCEMENT_UNAVAILABLE",s);}
}
