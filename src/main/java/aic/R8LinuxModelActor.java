package aic;

import aic.R8EvidenceStore.ContentRef;
import aic.R8GuardChannel.Ref;
import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.*;
import java.util.function.Supplier;

/** Protected Linux egress broker. TLS and HTTP are executed by the isolated compiler worker.
 * The separate supervisor forwards only bounded ciphertext to the approved destination. */
final class R8LinuxModelActor implements R8InstalledModelAuthority.MeasuredActor,AutoCloseable {
    private static final LinkOption NOFOLLOW=LinkOption.NOFOLLOW_LINKS;
    private record Endpoint(R8ModelTransport.Purpose purpose,Map<String,Object> profile,InetAddress address,String digest){}
    private final R8Policy.Grant grant;
    private final Supplier<R8GuardSupervisor> supervisor;
    private final Path path;
    private final Path isolation;
    private final String socketIdentity;
    private final R8LinuxModelSocket listener;
    private final Map<String,Endpoint> endpoints;
    private final Set<Path> credentialPaths;
    private final Map<String,Object> readback;
    private volatile boolean stopped;
    private volatile Relay active;
    private R8LinuxModelActor(R8Policy.Grant grant,Supplier<R8GuardSupervisor> supervisor,Path path,Path isolation,String socketIdentity,
                              R8LinuxModelSocket listener,Map<String,Endpoint> endpoints,Set<Path> credentialPaths,Map<String,Object> readback){
        this.grant=grant;this.supervisor=supervisor;this.path=path;this.isolation=isolation;this.socketIdentity=socketIdentity;this.listener=listener;
        this.endpoints=Map.copyOf(endpoints);this.credentialPaths=Set.copyOf(credentialPaths);this.readback=Map.copyOf(readback);
    }
    private static AicException blocked(String reason){return new AicException("E_ENFORCEMENT_UNAVAILABLE",reason);}
    private static void require(boolean ok,String reason){if(!ok)throw blocked(reason);}
    private static String text(Map<String,Object> row,String key){return Json.text(row.get(key));}
    private static ContentRef content(Ref ref){return R8EvidenceManifest.guardRef(ref.wire());}
    private static String socketIdentity(Path path)throws IOException{
        Map<String,Object> actual=Files.readAttributes(path,"unix:mode,dev,ino,uid,gid",NOFOLLOW);
        int mode=(Integer)actual.get("mode");
        if((mode&0170000)!=0140000||(mode&0777)!=0600)throw new IOException("Protected pathname socket mode differs");
        return Archive.sha256(Json.bytes(actual));
    }
    private static InetAddress address(String value)throws IOException{
        InetAddress address;
        if(value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")){
            String[] fields=value.split("\\.");byte[] ip=new byte[4];
            for(int i=0;i<4;i++){int octet=Integer.parseInt(fields[i]);if(octet>255||!fields[i].equals(Integer.toString(octet)))throw new IOException("Noncanonical IPv4 endpoint");ip[i]=(byte)octet;}
            address=InetAddress.getByAddress(ip);
        }else if(value.contains(":")&&value.matches("[0-9a-fA-F:]+"))address=InetAddress.getByName(value);
        else throw new IOException("Endpoint requires exact approved numeric network address");
        if(address.isAnyLocalAddress()||address.isLinkLocalAddress()||address.isLoopbackAddress()||address.isSiteLocalAddress()||address.isMulticastAddress())
            throw new IOException("Unadmitted endpoint address scope");
        return address;
    }
    static R8LinuxModelActor install(R8GuardLauncher.VerifiedBootstrap verified,R8Policy.Grant grant,R8HostProviders.Bound host,R8PrivateStage stage,
                                     R8Budget budget,R8LocalApprovalLedger ledger,byte[] authorization,Supplier<R8GuardSupervisor> supervisor){
        require(host.grant==grant&&grant.authorizationDigest().equals(Archive.sha256(authorization)),"Actual model installation grant differs");
        require(host.prepared.install.facilities() instanceof R8HostProviders.LinuxFacilities,"Actual Linux egress provider unavailable");
        var linux=(R8HostProviders.LinuxFacilities)host.prepared.install.facilities();
        Path isolation=linux.isolationRoot(),path=stage.directory().resolve(R8LinuxModelWorker.SOCKET_NAME);
        Map<String,Endpoint> endpoints=new LinkedHashMap<>();Set<Path> credentials=new LinkedHashSet<>();
        var approvals=ledger.scopedApprovals(authorization,Set.of("MODEL_SOURCE:","MODEL_CREDENTIAL:"));
        try{
            for(var approval:approvals){
                String role=approval.role();
                if(role.startsWith("MODEL_CREDENTIAL:")){
                    Map<String,Object> locator=Json.object(Json.parse(approval.approval().evidence().bytes()));
                    R8InstalledModelCredential.resolve(locator,grant);
                    Path credential=Path.of(text(locator,"path"));
                    Path visible=credential.startsWith(stage.directory())?credential:isolation.resolve(credential.toString().substring(1));
                    require(Files.isRegularFile(visible,NOFOLLOW)&&Files.isSameFile(credential,visible),"Actual approved credential is not the same protected file inside worker isolation");
                    require(Files.getOwner(credential,NOFOLLOW).getName().equals(linux.sandboxUser())&&Files.getPosixFilePermissions(credential,NOFOLLOW).contains(java.nio.file.attribute.PosixFilePermission.OWNER_READ),"Approved credential is not readable by actual sandbox principal");
                    credentials.add(credential);continue;
                }
                R8ModelTransport.Purpose purpose=role.endsWith(":count-endpoint")?R8ModelTransport.Purpose.COUNT_INPUT_TOKENS:
                        role.endsWith(":generation-endpoint")?R8ModelTransport.Purpose.INVOKE_MODEL:null;
                if(purpose==null)continue;
                byte[] bytes=approval.approval().evidence().bytes();Map<String,Object> document=Json.object(Json.parse(bytes));
                require(approval.key().digest().equals(Archive.sha256(bytes))&&R8ModelTransport.PROVIDER.equals(document.get("provider_id"))&&R8ModelTransport.endpoint(purpose).equals(document.get("endpoint")),"Actual approved egress endpoint differs");
                Map<String,Object> profile=Map.copyOf(Json.object(document.get("model_profile")));
                require(grant.modelEndpoints().stream().anyMatch(e->e.endpoint().equals(R8ModelTransport.endpoint(purpose))&&e.providerId().equals(R8ModelTransport.PROVIDER)&&e.modelProfile().equals(profile)),"Actual endpoint absent from run grant");
                List<Object> pinned=Json.array(document.get("network_addresses"));require(!pinned.isEmpty()&&pinned.size()<=16,"No bounded approved numeric network address");
                List<InetAddress> addresses=new ArrayList<>();for(Object pin:pinned)addresses.add(address(Json.text(pin)));
                // Exactly one connection; no fallback address, DNS resolution, redirect or retry.
                Endpoint endpoint=new Endpoint(purpose,profile,addresses.get(0),approval.key().digest());
                require(endpoints.putIfAbsent(endpoint.digest(),endpoint)==null,"Duplicate endpoint approval");
            }
            require(!credentials.isEmpty()&&!endpoints.isEmpty(),"Independent installed model route/credential unavailable");
            for(var approved:grant.modelEndpoints())if(approved.providerId().equals(R8ModelTransport.PROVIDER)){
                require(endpoints.values().stream().anyMatch(e->e.profile().equals(approved.modelProfile())&&R8ModelTransport.endpoint(e.purpose()).equals(approved.endpoint())),"Approved run model endpoint has no numeric route binding");
            }
            for(var endpoint:endpoints.values())require(endpoints.values().stream().anyMatch(e->e.profile().equals(endpoint.profile())&&e.purpose()!=endpoint.purpose()),"Actual model count/generation pair missing");
            grant.require(R8Policy.Action.WRITE_STAGING);Set<String> roots=grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
            require(Files.notExists(path,NOFOLLOW),"Model relay socket path already exists");
            R8Budget.FileReservation reservation=budget.reserveFileEntries(roots,1);
            R8LinuxModelSocket listener=null;boolean created=false,settled=false;
            try{
                listener=R8LinuxModelSocket.listen(path);created=true;
                Files.setOwner(path,Files.getOwner(stage.directory(),NOFOLLOW));
                Files.setPosixFilePermissions(path,PosixFilePermissions.fromString("rw-------"));
                String identity=socketIdentity(path);
                // Perform an actual local kernel SO_PEERCRED round trip, without network/model traffic.
                long deadline=System.nanoTime()+2_000_000_000L;
                R8LinuxModelSocket.Peer peer;
                try(SocketChannel probe=SocketChannel.open(StandardProtocolFamily.UNIX)){
                    probe.connect(UnixDomainSocketAddress.of(path));
                    try(R8LinuxModelSocket accepted=listener.accept(deadline)){peer=accepted.peer();}
                }
                require(peer.pid()==ProcessHandle.current().pid()&&peer.pid()==verified.child().pid(),"Actual kernel relay observer PID differs");
                budget.consumeFileEntries(reservation,1);budget.settleFileEntries(reservation,R8Budget.Settlement.KNOWN_COMPLETE);settled=true;
                List<Map<String,Object>> routes=endpoints.values().stream().map(e->Json.obj("endpoint",R8ModelTransport.endpoint(e.purpose()),
                        "endpoint_approval_sha256",e.digest(),"numeric_address",e.address().getHostAddress(),"port",443)).toList();
                Map<String,Object> actual=Json.obj("kind","ACTUAL_LINUX_PROTECTED_MODEL_RELAY","run_id",stage.runId(),"authorization_sha256",grant.authorizationDigest(),
                        "actual_socket_identity",identity,"actual_kernel_peer_pid",Long.toString(peer.pid()),"actual_kernel_peer_uid",Long.toString(peer.uid()),
                        "actual_listener_owner",Files.getOwner(path,NOFOLLOW).getName(),"actual_listener_mode","0600","actual_routes",routes,
                        "worker_isolation_root",isolation.toString(),"credential_file_count",credentials.size(),
                        "meter_layer","SUPERVISOR_TCP_STREAM_CIPHERTEXT","external_connections_before_action",0);
                return new R8LinuxModelActor(grant,supervisor,path,isolation,identity,listener,endpoints,credentials,actual);
            }catch(IOException|RuntimeException|LinkageError failure){
                if(listener!=null)try{listener.close();}catch(IOException ignored){}
                if(created)try{Files.delete(path);}catch(IOException ignored){}
                if(!settled)budget.settleFileEntries(reservation,created||Files.exists(path,NOFOLLOW)?R8Budget.Settlement.UNKNOWN:R8Budget.Settlement.PROVEN_UNSENT);
                throw blocked("Actual protected model socket/peer metering unavailable");
            }
        }catch(IOException|IllegalArgumentException failure){throw blocked("Actual installed Linux model route or credential scope unavailable");}
    }
    Map<String,Object> readback(){return Collections.unmodifiableMap(Json.object(Json.parse(Json.bytes(readback))));}
    Set<Path> credentialPaths(){return credentialPaths;}
    private R8GuardSupervisor guard(){return Objects.requireNonNull(supervisor.get());}
    private void current(long deadline){
        require(!stopped&&System.nanoTime()-deadline<0&&Instant.now().isBefore(grant.expiry()),"Actual model egress admissions closed or expired");
        try{require(socketIdentity.equals(socketIdentity(path)),"Protected socket identity changed");}
        catch(IOException failure){throw blocked("Actual protected model pathname unavailable");}
    }
    private record Worker(long pid,String generation,String netns,long uid){}
    private Worker worker(Ref actor){
        guard().verifyControllerNativeProof(actor);Map<String,Object> doc=guard().readNativeAdmissionContent(actor);
        long pid=Long.parseLong(text(doc,"actor_id"));String generation=text(doc,"actor_generation");
        try{
            Path proc=Path.of("/proc",Long.toString(pid));String stat=Files.readString(proc.resolve("stat"));
            String[] fields=stat.substring(stat.lastIndexOf(')')+2).trim().split("\\s+");
            require(fields.length>19&&generation.equals(fields[19]),"Actual model worker generation differs");
            String network=Files.readSymbolicLink(proc.resolve("ns/net")).toString();
            require(!network.equals(Files.readSymbolicLink(Path.of("/proc/self/ns/net")).toString()),"Actual worker has ambient external network");
            String uid=Files.readString(proc.resolve("status")).lines().filter(line->line.startsWith("Uid:")).findFirst().orElseThrow().substring(4).trim().split("\\s+")[1];
            return new Worker(pid,generation,network,Long.parseLong(uid));
        }catch(IOException|RuntimeException failure){throw blocked("Actual measured model actor identity unavailable");}
    }
    private Endpoint endpoint(R8ModelBrokerProvider.LogicalSpec logical,R8ModelTransport.Purpose purpose){
        ContentRef ref=(purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?logical.count():logical.generation()).endpointRef();
        Endpoint actual=endpoints.get(ref.sha256());
        require(actual!=null&&actual.purpose()==purpose&&logical.request().qualification().modelProfile().equals(actual.profile()),"Actual endpoint pinned approval differs");
        return actual;
    }
    @Override public void preflight(R8ModelBrokerProvider.LogicalSpec logical,Ref actor,long deadline){
        current(deadline);worker(actor);
        for(var purpose:R8ModelTransport.Purpose.values()){
            endpoint(logical,purpose);
            var allowance=purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?logical.count():logical.generation();
            require(allowance.out()>logical.request().bodyBytes(purpose)&&allowance.in()>0,"Actual protected TLS directional allowance unavailable");
        }
    }
    private record Session(R8ModelTransport.NetworkScope scope,Endpoint endpoint,Worker worker,Ref actor,ContentRef body) implements R8ModelTransport.NetworkSession{
        public void verifyCurrent(URI uri,ContentRef actual,long deadline){require(uri.toString().equals(R8ModelTransport.endpoint(scope.purpose()))&&body.equals(actual)&&System.nanoTime()-deadline<0,"Actual physical scope differs");}
        public void handoffObserved(Instant actual){throw blocked("Only guarded relay records actual handoff");}
        public void outboundBodyObserved(long actual){throw blocked("Only guarded relay observes actual directional transfer");}
        public void inboundBodyObserved(long actual){throw blocked("Only guarded relay observes actual directional transfer");}
        public R8ModelTransport.NetworkObservation terminate(boolean complete){throw blocked("Only guarded relay terminates actual session");}
        public void protectiveStop(String reason){throw blocked("Only guarded relay owns physical stop");}
    }
    @Override public R8ModelTransport.NetworkSession dispatch(R8EffectBroker.Plan plan,R8ModelBrokerProvider.LogicalSpec logical,R8ModelTransport.Purpose purpose,Ref actor,long deadline){
        current(deadline);Worker worker=worker(actor);Endpoint endpoint=endpoint(logical,purpose);
        require(plan.actorId().equals(Long.toString(worker.pid())),"Physical model actor differs from protected worker");
        var allowance=purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?logical.count():logical.generation();
        Ref proof=guard().retainMetadata("actual-model-network-admission",Json.obj("kind","ACTUAL_MODEL_NETWORK_ADMISSION","run_id",plan.identity().get("run_id"),
                "operation_id",plan.operationId(),"actor_ref",actor.wire(),"actor_pid",Long.toString(worker.pid()),"actor_generation",worker.generation(),
                "worker_netns",worker.netns(),"socket_identity",socketIdentity,"endpoint_approval_sha256",endpoint.digest(),
                "endpoint_address",endpoint.address().getHostAddress(),"out_bound",Long.toString(allowance.out()),"in_bound",Long.toString(allowance.in())));
        var scope=new R8ModelTransport.NetworkScope(Json.text(plan.identity().get("run_id")),plan.attemptId(),plan.operationId(),plan.actorId(),logical.guardIdentity(),
                allowance.dispatchId(),purpose,worker.pid(),worker.generation(),allowance.out(),allowance.in(),allowance.bodyCap(),content(proof));
        return new Session(scope,endpoint,worker,actor,logical.request().bodyRef(purpose));
    }
    @Override public R8ModelBrokerProvider.StartedDispatch start(R8EffectBroker.Lease lease,R8ModelBrokerProvider.LogicalSpec logical,R8ModelBrokerProvider.DispatchSpec dispatch,R8ModelTransport.SecretAccess secret,long deadline){
        Session session=(Session)dispatch.network();current(deadline);
        require(worker(session.actor()).equals(session.worker())&&session.scope().dispatchId().equals(lease.plan.operationId()),"Actual protected dispatch actor/lease differs");
        synchronized(this){require(active==null||active.terminated,"Another physical model route remains active");}
        R8LinuxModelSocket local=null;Relay relay=null;
        try{
            local=listener.accept(deadline);R8LinuxModelSocket.Peer peer=local.peer();
            require(peer.pid()==session.worker().pid()&&peer.uid()==session.worker().uid()&&worker(session.actor()).equals(session.worker()),"Kernel relay peer is not actual guarded actor");
            int extent=integer(local,deadline);require(extent>0&&extent<=R8LinuxModelWorker.MAX_TERMINAL,"Invalid actual model handoff extent");
            Map<String,Object> handoff=Json.object(Json.parse(read(local,extent,deadline)));
            require(handoff.keySet().equals(Set.of("dispatch_id","purpose","body_sha256","body_bytes"))&&session.scope().dispatchId().equals(handoff.get("dispatch_id"))&&session.scope().purpose().name().equals(handoff.get("purpose"))
                    &&session.body().sha256().equals(handoff.get("body_sha256"))&&session.body().sizeBytes()==R8Budget.unsigned(handoff.get("body_bytes")),"Actual worker transport handoff differs from lease");
            current(deadline);secret.requireCurrent();
            relay=new Relay(session,local,peer,secret,deadline);
            relay.prepare();
            synchronized(this){require(!stopped,"Protected model stop observed before network handoff");active=relay;}
            relay.initiate();relay.begin();return relay;
        }catch(IOException|RuntimeException failure){
            if(relay!=null)relay.abortBeforeThread();
            else if(local!=null)try{local.close();}catch(IOException ignored){}
            if(relay!=null&&relay.start!=null)throw blocked("Actual external transport initiation occurred with uncertain completion");
            throw new R8ModelBrokerProvider.ProvedUnstarted();
        }
    }
    private static byte[] read(R8LinuxModelSocket local,int count,long deadline)throws IOException{byte[] data=new byte[count];local.readFully(data,deadline);return data;}
    private static int integer(R8LinuxModelSocket local,long deadline)throws IOException{return ByteBuffer.wrap(read(local,4,deadline)).getInt();}
    private static void integer(R8LinuxModelSocket local,int value,long deadline)throws IOException{local.writeFully(ByteBuffer.allocate(4).putInt(value).array(),deadline);}
    private final class Relay implements R8ModelBrokerProvider.StartedDispatch {
        private final Session session;private final R8LinuxModelSocket local;private final R8LinuxModelSocket.Peer peer;
        private final R8ModelTransport.SecretAccess secret;private final long deadline;
        private Instant start;private boolean connectFailed;
        private volatile SocketChannel remote;private volatile Thread thread;private volatile boolean stop,terminated;
        private volatile boolean networkClosed,localClosed,violation;
        private long out,in;private Map<String,Object> terminal;private byte[] raw;
        Relay(Session session,R8LinuxModelSocket local,R8LinuxModelSocket.Peer peer,R8ModelTransport.SecretAccess secret,long deadline){
            this.session=session;this.local=local;this.peer=peer;this.secret=secret;this.deadline=deadline;
        }
        void begin(){thread=new Thread(this::run,"aic-linux-protected-model-relay");thread.setDaemon(true);thread.start();}
        @Override public Instant actualStart(){return start;}
        private void check()throws IOException{if(stop||stopped||System.nanoTime()-deadline>=0||Thread.currentThread().isInterrupted())throw new IOException("Actual egress stopped or expired");}
        private void ready(SocketChannel socket,int operation)throws IOException{
            try(Selector selector=Selector.open()){
                socket.register(selector,operation);
                while(true){check();if(selector.select(Math.max(1,Math.min(50,(deadline-System.nanoTime())/1_000_000)))>0)return;}
            }
        }
        private void prepare()throws IOException{
            check();remote=SocketChannel.open(session.endpoint().address() instanceof Inet6Address?StandardProtocolFamily.INET6:StandardProtocolFamily.INET);
            remote.configureBlocking(false);
        }
        private void initiate()throws IOException{
            check();InetSocketAddress destination=new InetSocketAddress(session.endpoint().address(),443);
            // The authenticated HTTP adapter has handed off the request. The physical effect
            // starts at the one actual external connect invocation, after socket preparation.
            start=Instant.now();
            try{remote.connect(destination);}catch(IOException|RuntimeException failure){connectFailed=true;}
        }
        private void connect()throws IOException{
            if(connectFailed)throw new IOException("Actual external transport initiation failed");
            if(!remote.isConnected())while(!remote.finishConnect())ready(remote,SelectionKey.OP_CONNECT);
            require(remote.getRemoteAddress().equals(new InetSocketAddress(session.endpoint().address(),443)),"Actual connected numeric endpoint differs");
            byte[] actual=session.endpoint().address().getAddress();integer(local,actual.length,deadline);local.writeFully(actual,deadline);
        }
        private void abortBeforeThread(){
            try{closeNetwork();}catch(IOException failure){networkClosed=false;}
            try{local.close();localClosed=true;}catch(IOException failure){localClosed=false;}
            terminated=true;
        }
        private void send(int n)throws IOException{
            if(n<=0||n>R8LinuxModelWorker.CHUNK||n>session.scope().networkOutBound()-out){violation=true;integer(local,-2,deadline);closeNetwork();return;}
            ByteBuffer buffer=ByteBuffer.wrap(read(local,n,deadline));
            while(buffer.hasRemaining()){check();int sent=remote.write(buffer);if(sent==0)ready(remote,SelectionKey.OP_WRITE);else out+=sent;}
            integer(local,n,deadline);
        }
        private void receive(int requested)throws IOException{
            if(requested<=0||requested>R8LinuxModelWorker.CHUNK){violation=true;integer(local,-2,deadline);closeNetwork();return;}
            int available=(int)Math.min(requested,session.scope().networkInBound()-in);
            if(available<=0){violation=true;integer(local,-2,deadline);closeNetwork();return;}
            ByteBuffer buffer=ByteBuffer.allocate(available);int received;
            do{check();received=remote.read(buffer);if(received==0)ready(remote,SelectionKey.OP_READ);}while(received==0);
            if(received>0)in+=received;
            integer(local,received,deadline);if(received>0)local.writeFully(Arrays.copyOf(buffer.array(),received),deadline);
        }
        private void closeNetwork()throws IOException{
            SocketChannel socket=remote;if(socket!=null)socket.close();networkClosed=socket==null||!socket.isOpen();
        }
        private void report()throws IOException{
            require(networkClosed,"Worker reported terminal before actual controlled network close");
            int extent=integer(local,deadline);require(extent>0&&extent<=R8LinuxModelWorker.MAX_TERMINAL,"Invalid guarded model terminal extent");
            Map<String,Object> actual=Json.object(Json.parse(read(local,extent,deadline)));
            require(actual.keySet().equals(Set.of("http_status","provider_request_id","body_bytes_handed","body_bytes_received","full_body","secret_detected","known_limit","completed_at","raw_present")),"Actual model terminal fields differ");
            int size=integer(local,deadline);require(size>=0&&size<=session.scope().responseBodyCap(),"Actual model safe body extent exceeds scope");
            byte[] bytes=read(local,size,deadline);
            boolean present=Boolean.TRUE.equals(actual.get("raw_present")),full=Boolean.TRUE.equals(actual.get("full_body"));
            require(!present&&size==0||present&&R8Budget.unsigned(actual.get("body_bytes_received"))==size,"Actual retained model body extent differs");
            require(R8Budget.unsigned(actual.get("body_bytes_handed"))<=session.body().sizeBytes(),"Actual handed body extent outside scope");
            if(present)try(var credential=R8ModelTransport.Credential.acquire(secret)){
                require(!R8ModelTransport.containsSecret(bytes,credential,!full),"Unsafe credential material in model terminal");
            }
            raw=present?bytes:null;terminal=actual;
        }
        private void run(){
            try{
                connect();
                while(true){
                    check();int command=integer(local,deadline);
                    if(command==R8LinuxModelWorker.SEND){if(networkClosed)throw new IOException("Network closed");send(integer(local,deadline));}
                    else if(command==R8LinuxModelWorker.RECEIVE){if(networkClosed)throw new IOException("Network closed");receive(integer(local,deadline));}
                    else if(command==R8LinuxModelWorker.CLOSE_NETWORK){closeNetwork();integer(local,0,deadline);}
                    else if(command==R8LinuxModelWorker.TERMINAL){report();return;}
                    else throw new IOException("Unknown protected relay command");
                }
            }catch(IOException|RuntimeException failure){/* terminal may be unavailable; preserve independently metered counts */}
            finally{
                try{closeNetwork();}catch(IOException failure){networkClosed=false;}
                try{local.close();localClosed=true;}catch(IOException failure){localClosed=false;}
                terminated=true;
            }
        }
        @Override public void stop(){
            stop=true;local.shutdown();SocketChannel socket=remote;if(socket!=null)try{socket.close();}catch(IOException ignored){}
        }
        @Override public R8ModelTransport.DispatchResult finish(){
            Thread worker=thread;
            try{
                while(worker.isAlive()){
                    long remaining=deadline-System.nanoTime();if(remaining<=0){stop();break;}
                    worker.join(Math.max(1,Math.min(50,remaining/1_000_000)));
                }
                if(worker.isAlive())worker.join(500);
            }catch(InterruptedException interrupted){stop();Thread.currentThread().interrupt();}
            boolean quiescent=terminated&&networkClosed&&localClosed;
            var scope=session.scope();
            Ref evidence=guard().retainMetadata("actual-model-network-terminal",Json.obj("kind","ACTUAL_MEASURED_MODEL_NETWORK_TERMINAL","run_id",scope.runId(),"operation_id",scope.operationId(),
                    "actor_id",scope.actorId(),"actor_generation",scope.actorGeneration(),"dispatch_id",scope.dispatchId(),"socket_identity",socketIdentity,
                    "kernel_peer_pid",Long.toString(peer.pid()),"kernel_peer_uid",Long.toString(peer.uid()),"endpoint_address",session.endpoint().address().getHostAddress(),
                    "network_out_bytes",quiescent?Long.toString(out):null,"network_in_bytes",quiescent?Long.toString(in):null,
                    "actual_start",start.toString(),"actual_external_connect_initiated",true,"physical_starts",1,"actual_network_closed",networkClosed,"actual_local_closed",localClosed,
                    "actual_relay_terminated",terminated,"limit_violation",violation));
            var network=new R8ModelTransport.NetworkObservation(scope.runId(),scope.operationId(),scope.actorId(),scope.dispatchId(),1L,quiescent?out:null,quiescent?in:null,quiescent,quiescent,violation,content(evidence));
            Map<String,Object> actual=terminal;boolean complete=actual!=null&&Boolean.TRUE.equals(actual.get("full_body"));
            boolean unsafe=actual!=null&&Boolean.TRUE.equals(actual.get("secret_detected"));
            boolean limit=violation||actual!=null&&Boolean.TRUE.equals(actual.get("known_limit"));
            long handed=actual==null?0:R8Budget.unsigned(actual.get("body_bytes_handed")),received=actual==null?0:R8Budget.unsigned(actual.get("body_bytes_received"));
            Integer http=actual==null||actual.get("http_status")==null?null:Math.toIntExact(R8Budget.unsigned(actual.get("http_status")));
            String providerId=actual==null||actual.get("provider_request_id")==null?null:Json.text(actual.get("provider_request_id"));
            if(providerId!=null)try(var credential=R8ModelTransport.Credential.acquire(secret)){providerId=R8ModelTransport.safeRequestId(providerId,credential);}
            boolean exact=quiescent&&complete&&!unsafe&&http!=null&&(http<200||http>=300||handed==session.body().sizeBytes());
            var state=exact&&!limit?R8ModelTransport.TransportState.COMPLETED:limit&&quiescent?R8ModelTransport.TransportState.LIMIT_REACHED:R8ModelTransport.TransportState.UNKNOWN;
            Instant completed=actual==null||actual.get("completed_at")==null?null:Instant.parse(Json.text(actual.get("completed_at")));
            return new R8ModelTransport.DispatchResult(scope.purpose(),scope.dispatchId(),state,start,completed,http,providerId,handed,received,raw,complete,unsafe,limit,network,
                    state==R8ModelTransport.TransportState.COMPLETED?null:"Actual controlled transport terminal incomplete or limited");
        }
    }
    @Override public void stop(String reason){
        stopped=true;Relay relay=active;if(relay!=null)relay.stop();
        listener.shutdown();
        try{listener.close();if(socketIdentity.equals(socketIdentity(path)))Files.delete(path);else throw blocked("Actual relay pathname identity changed");}
        catch(NoSuchFileException alreadyGone){/* no live pathname */}
        catch(IOException failure){throw blocked("Actual relay socket closure unavailable");}
    }
    @Override public void close(){if(!stopped)stop("Model admissions closed");}
}
