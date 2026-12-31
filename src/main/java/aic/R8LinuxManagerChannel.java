package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.util.*;
import jdk.net.ExtendedSocketOptions;

/** Bounded process-free client for the already-running local systemd manager.
 * D-Bus wire protocol: https://dbus.freedesktop.org/doc/dbus-specification.html
 * Manager interface: https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html
 * No activation or interactive authorization is permitted. */
final class R8LinuxManagerChannel implements AutoCloseable {
    private static final Path SOCKET=Path.of("/run/dbus/system_bus_socket");
    private static final String BUS="org.freedesktop.DBus",BUS_PATH="/org/freedesktop/DBus";
    private static final String SYSTEMD="org.freedesktop.systemd1",MANAGER=SYSTEMD+".Manager",MANAGER_PATH="/org/freedesktop/systemd1";
    private static final String PROPERTIES="org.freedesktop.DBus.Properties",UNIT=SYSTEMD+".Unit";
    private static final int MAX_MESSAGE=262_144,MAX_SIGNALS=64;
    private static final long CALL_NS=1_000_000_000L;
    private static final Set<String> UNIT_PROPERTIES=Set.of("Id","ActiveState","SubState","InvocationID","BindsTo","After");
    private static final Set<String> STRING_PROPERTIES=Set.of("Id","ActiveState","SubState","ControlGroup","Restart","RootDirectory","User","KillMode","ProtectSystem","Result","Type","PAMName");
    private static final Set<String> BOOL_PROPERTIES=Set.of("RemainAfterExit","NoNewPrivileges","ProtectControlGroups","PrivateNetwork","PrivateDevices","PrivateMounts","PrivatePIDs","RestrictSUIDSGID","Delegate","MemoryOOMGroup");
    private static final Set<String> UINT32_PROPERTIES=Set.of("MainPID","ControlPID");
    private static final Set<String> INT32_PROPERTIES=Set.of("ExecMainCode","ExecMainStatus");
    private static final Set<String> UINT64_PROPERTIES=Set.of("MemoryMax","TasksMax","LimitFSIZE","LimitFSIZESoft","ExecMainStartTimestampMonotonic");
    private static final Set<String> SUPPORTED_PROPERTIES=Set.of("Id","ActiveState","SubState","InvocationID","BindsTo","After","ControlGroup","MainPID","ControlPID","MemoryMax","TasksMax","Restart","RemainAfterExit","NoNewPrivileges","ProtectControlGroups","RootDirectory","PrivateNetwork","PrivateDevices","PrivateMounts","PrivatePIDs","RestrictNamespaces","RestrictSUIDSGID","Delegate","User","KillMode","ProtectSystem","CapabilityBoundingSet","AmbientCapabilities","BindPaths","ReadWritePaths","MemoryOOMGroup","LimitFSIZE","LimitFSIZESoft","ExecMainCode","ExecMainStatus","ExecMainStartTimestampMonotonic","Result","Type","PAMName","OpenFile");
    private final SocketChannel socket;
    private final Selector selector;
    private final Map<String,Object> socketIdentity;
    private final String ownName,busId,managerOwner,managerGeneration,managerVersion,peerUser;
    private final Map<String,Object> managerImage;
    private final Map<String,String> unitPaths=new LinkedHashMap<>();
    private int nextSerial;
    private boolean closed;

    private R8LinuxManagerChannel(SocketChannel socket,Selector selector,Map<String,Object> endpoint,String peerUser) throws IOException {
        this.socket=socket;this.selector=selector;this.socketIdentity=endpoint;this.peerUser=peerUser;
        String uid=effectiveUid();long deadline=deadline();
        write(ByteBuffer.wrap(("\0AUTH EXTERNAL "+HexFormat.of().formatHex(uid.getBytes(StandardCharsets.US_ASCII))+"\r\n").getBytes(StandardCharsets.US_ASCII)),deadline);
        String auth=authLine(deadline);require(auth.matches("OK [0-9a-fA-F]{32}"),"Local system bus EXTERNAL authentication failed");busId=auth.substring(3).toLowerCase(Locale.ROOT);
        write(ByteBuffer.wrap("BEGIN\r\n".getBytes(StandardCharsets.US_ASCII)),deadline);
        ownName=stringReply(call(BUS,BUS_PATH,BUS,"Hello","",new Writer(),BUS,deadline),"s");require(uniqueName(ownName),"System bus did not assign an exact unique name");
        managerOwner=stringReply(busCall("GetNameOwner",SYSTEMD),"s");require(uniqueName(managerOwner),"Actual system manager owner unavailable");
        long managerPid=unsignedReply(busCall("GetConnectionUnixProcessID",managerOwner));
        long managerUid=unsignedReply(busCall("GetConnectionUnixUser",managerOwner));
        require(managerPid==1&&managerUid==0,"Local system manager is not actual root PID 1");
        managerImage=managerImage();managerGeneration=pidOneGeneration();
        Writer versionRequest=new Writer();versionRequest.string(MANAGER);versionRequest.string("Version");
        Message version=call(managerOwner,MANAGER_PATH,PROPERTIES,"Get","ss",versionRequest,managerOwner,deadline());
        require(version.signature().equals("v"),"Actual systemd version property differs");Reader versionBody=version.bodyReader();require(versionBody.signature().equals("s"),"Actual systemd version type differs");managerVersion=versionBody.string();versionBody.end();
        require(!managerVersion.isBlank()&&managerVersion.length()<=256,"Actual systemd version identity unavailable");checkManager();
    }

    static R8LinuxManagerChannel open() throws IOException {
        Map<String,Object> endpoint=protectedEndpoint();SocketChannel socket=SocketChannel.open(StandardProtocolFamily.UNIX);Selector selector=Selector.open();
        try{
            socket.configureBlocking(false);socket.register(selector,0);
            long deadline=deadline();if(!socket.connect(UnixDomainSocketAddress.of(SOCKET))){while(!socket.finishConnect())waitReady(selector,socket,SelectionKey.OP_CONNECT,deadline);}
            require(endpoint.equals(protectedEndpoint()),"Actual system bus socket changed during connect");
            UserPrincipal peer=socket.getOption(ExtendedSocketOptions.SO_PEERCRED).user();
            require(peer!=null&&Set.of("root","messagebus").contains(peer.getName())&&peer.equals(SOCKET.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(peer.getName())),"Actual system bus peer credentials differ from protected local daemon identities");
            return new R8LinuxManagerChannel(socket,selector,endpoint,peer.getName());
        }catch(IOException|RuntimeException|LinkageError failure){try{socket.close();}finally{selector.close();}throw failure;}
    }

    synchronized Map<String,Object> evidence(){
        return Json.obj("kind","LOCAL_AUTHENTICATED_SYSTEMD_DBUS","socket",SOCKET.toString(),"actual_socket_identity",socketIdentity,"peer_user",peerUser,
                "bus_id",busId,"connection_unique_name",ownName,"manager_unique_owner",managerOwner,"manager_pid","1","manager_native_generation",managerGeneration,
                "actual_manager_version",managerVersion,"actual_manager_image",managerImage,
                "authentication","EXTERNAL","auto_activation",false,"interactive_authorization",false,"new_process_for_query",false);
    }

    /** Exact local unit property readback, preserving the provider's string-valued caller contract. */
    synchronized Map<String,String> show(String name,String... fields) throws IOException {
        unitName(name);require(fields.length>0&&fields.length<=SUPPORTED_PROPERTIES.size(),"Systemd property request bound differs");
        checkManager();String path=unitPath(name);Map<String,String> result=new LinkedHashMap<>();
        String specific=SYSTEMD+(name.endsWith(".slice")?".Slice":".Service");
        long expiry=deadline();
        for(String field:fields){
            require(SUPPORTED_PROPERTIES.contains(field)&&!result.containsKey(field),"Unsupported or duplicate actual manager property");
            Writer value=new Writer();value.string(UNIT_PROPERTIES.contains(field)?UNIT:specific);value.string(field);
            Message reply=call(managerOwner,path,PROPERTIES,"Get","ss",value,managerOwner,expiry);
            require("v".equals(reply.signature()),"Actual property reply is not a variant");Reader data=reply.bodyReader();String signature=data.signature();
            String decoded=property(field,signature,data);data.end();result.put(field,decoded);
        }
        checkManager();return Map.copyOf(result);
    }
    /** Actual, authenticated service-manager command population and per-command completion fields. */
    record Command(String path,List<String> argv,boolean ignoreFailure,long startMonotonic,long endMonotonic,long pid,int code,int status){Command{argv=List.copyOf(argv);}}
    synchronized List<Command> commands(String name,String property)throws IOException{
        require(name.endsWith(".service")&&Set.of("ExecStart","ExecStartPre","ExecStartPost","ExecStop","ExecStopPost","ExecReload").contains(property),"Actual service command property outside launch scope");
        checkManager();Writer request=new Writer();request.string(SYSTEMD+".Service");request.string(property);
        Message reply=call(managerOwner,unitPath(name),PROPERTIES,"Get","ss",request,managerOwner,deadline());
        require("v".equals(reply.signature()),"Actual service command property is not a variant");Reader data=reply.bodyReader();
        require("a(sasbttttuii)".equals(data.signature()),"Actual service command record signature differs");
        int end=data.arrayEnd(8);List<Command> result=new ArrayList<>();
        while(data.position()<end){
            require(result.size()<16,"Actual service command population exceeds bound");data.align(8);
            String path=data.string();List<String> argv=data.strings();boolean ignore=data.bool();data.u64();long start=data.u64();data.u64();long finish=data.u64();
            long pid=data.u32();int code=(int)data.u32(),status=(int)data.u32();
            result.add(new Command(path,argv,ignore,start,finish,pid,code,status));
        }
        require(data.position()==end,"Actual service command record extent differs");data.end();checkManager();return List.copyOf(result);
    }
    /** Stop only an AICompiler unit whose exact current invocation was independently observed. */
    synchronized String stop(String name,String invocation) throws IOException {
        require(name.matches("aic-r8-[0-9a-f]{32}\\.service")&&invocation.matches("[0-9a-f]{32}")&&!invocation.equals("0".repeat(32)),"Unbound manager stop scope");
        require(invocation.equals(show(name,"InvocationID").get("InvocationID")),"Actual manager invocation changed before stop");
        checkManager();Writer body=new Writer();body.string(name);body.string("fail");
        String job=stringReply(call(managerOwner,MANAGER_PATH,MANAGER,"StopUnit","ss",body,managerOwner,deadline()),"o");
        require(job.matches("/org/freedesktop/systemd1/job/[0-9]+"),"Actual manager stop job path differs");checkManager();return job;
    }

    /** Create one protected native bootstrap directly through the already authenticated manager.
     * Unlike a systemd-run process this consumes no hidden manager-client actor. There is no
     * ExecStartPre/Post/Stop helper: the only process created by the unit is the native root. */
    synchronized String startNativeRoot(String name,String slice,String user,Path isolation,Path root,Path working,
                                        List<String> gateArgv,int cpus,long wallMs,long memory,long tasks,long extent,
                                        String supervisorUnit,boolean bindLifetime,List<R8LinuxProtectedMapping.ManagerTransfer> transfers)throws IOException{
        require(name.matches("aic-r8-[0-9a-f]{32}\\.service")&&slice.matches("[A-Za-z0-9_.-]+[.]slice")
                &&user.matches("[A-Za-z_][A-Za-z0-9_-]*")&&!user.equals("root")&&isolation.isAbsolute()&&root.isAbsolute()
                &&working.startsWith(root)&&!gateArgv.isEmpty()&&Path.of(gateArgv.get(0)).isAbsolute()
                &&cpus>0&&wallMs>0&&memory>0&&tasks>0&&extent>0&&!transfers.isEmpty()
                &&transfers.stream().allMatch(t->t.source().toString().matches("/proc/"+ProcessHandle.current().pid()+"/fd/[0-9]+")),"Actual native transient unit scope unavailable");
        R8LinuxProtectedMapping.verifyTransferPopulation(transfers);
        checkManager();Writer body=new Writer();body.string(name);body.string("fail");
        body.array(8,()->{
            body.property("Slice","s",()->body.string(slice));body.property("Type","s",()->body.string("exec"));
            body.property("User","s",()->body.string(user));body.property("RootDirectory","s",()->body.string(isolation.toString()));
            body.property("WorkingDirectory","s",()->body.string(working.toString()));body.property("BindPaths","a(ssbt)",()->body.array(8,()->{
                body.align(8);body.string(root.toString());body.string(root.toString());body.u32(0);body.u64(0);
            }));body.property("ReadWritePaths","as",()->body.strings(List.of(root.toString())));
            body.property("ProtectSystem","s",()->body.string("strict"));
            for(String field:List.of("NoNewPrivileges","ProtectControlGroups","PrivateNetwork","PrivateDevices","PrivateMounts","PrivatePIDs","RestrictSUIDSGID","MemoryOOMGroup","CPUAccounting","MemoryAccounting","TasksAccounting","RemainAfterExit"))body.property(field,"b",()->body.u32(1));
            body.property("Delegate","b",()->body.u32(0));
            for(String field:List.of("CapabilityBoundingSet","AmbientCapabilities","RestrictNamespaces"))body.property(field,"t",()->body.u64(0));
            body.property("KillMode","s",()->body.string("control-group"));body.property("Restart","s",()->body.string("no"));
            body.property("StandardInput","s",()->body.string("null"));body.property("StandardOutput","s",()->body.string("null"));body.property("StandardError","s",()->body.string("null"));
            // systemd OpenFile opens the exact anonymous backing through the controller's live procfd
            // before the private root/namespace transition, then passes it as fd 3. No descriptor
            // from the worker or an independently opened arbitrary host path is accepted.
            body.property("OpenFile","a(sst)",()->body.array(8,()->{for(var transfer:transfers){body.align(8);body.string(transfer.source().toString());body.string(transfer.name());body.u64(0);}}));
            body.property("CPUQuotaPerSecUSec","t",()->body.u64(Math.multiplyExact((long)cpus,1_000_000L)));
            body.property("CPUQuotaPeriodUSec","t",()->body.u64(100_000));body.property("RuntimeMaxUSec","t",()->body.u64(Math.multiplyExact(wallMs,1000L)));
            body.property("MemoryMax","t",()->body.u64(memory));body.property("MemorySwapMax","t",()->body.u64(0));body.property("TasksMax","t",()->body.u64(tasks));
            body.property("LimitFSIZE","t",()->body.u64(extent));body.property("LimitFSIZESoft","t",()->body.u64(extent));
            body.property("SystemCallFilter","(bas)",()->{body.align(8);body.u32(0);body.strings(List.of("@mount","@reboot","@swap","@module","@raw-io","@privileged","ptrace","process_vm_readv","process_vm_writev","pidfd_getfd"));});
            if(bindLifetime){body.property("BindsTo","as",()->body.strings(List.of(supervisorUnit)));body.property("After","as",()->body.strings(List.of(supervisorUnit)));}
            body.property("ExecStart","a(sasb)",()->body.array(8,()->{body.align(8);body.string(gateArgv.get(0));body.strings(gateArgv);body.u32(0);}));
        });
        body.array(8,()->{}); // a(sa(sv)): no auxiliary units
        String job=stringReply(call(managerOwner,MANAGER_PATH,MANAGER,"StartTransientUnit","ssa(sv)a(sa(sv))",body,managerOwner,deadline()),"o");
        require(job.matches("/org/freedesktop/systemd1/job/[0-9]+"),"Actual native manager start job path differs");checkManager();return job;
    }
    private String unitPath(String name) throws IOException {
        Writer body=new Writer();body.string(name);String path=stringReply(call(managerOwner,MANAGER_PATH,MANAGER,"GetUnit","s",body,managerOwner,deadline()),"o");
        require(path.matches("/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+"),"Actual loaded systemd unit path invalid");String prior=unitPaths.putIfAbsent(name,path);require(prior==null||prior.equals(path),"Manager unit object identity changed");return path;
    }
    private void checkManager() throws IOException {
        require(!closed&&socketIdentity.equals(protectedEndpoint())&&managerGeneration.equals(pidOneGeneration())&&managerImage.equals(managerImage()),"Actual authenticated manager/socket identity changed");
        require(managerOwner.equals(stringReply(busCall("GetNameOwner",SYSTEMD),"s")),"Actual manager bus owner changed");
    }
    private Message busCall(String method,String value) throws IOException {Writer body=new Writer();body.string(value);return call(BUS,BUS_PATH,BUS,method,"s",body,BUS,deadline());}

    private Message call(String destination,String path,String iface,String member,String signature,Writer body,String expectedSender,long deadline) throws IOException {
        require(!closed&&nextSerial<Integer.MAX_VALUE,"Authenticated manager channel exhausted");int serial=++nextSerial;
        Writer header=new Writer();header.field(1,"o",path);header.field(2,"s",iface);header.field(3,"s",member);header.field(6,"s",destination);if(!signature.isEmpty())header.field(8,"g",signature);
        byte[] fields=header.bytes(),payload=body.bytes();require(fields.length+payload.length+24<=MAX_MESSAGE,"Manager request exceeds control extent");
        Writer message=new Writer();message.byteValue('l');message.byteValue(1);message.byteValue(2);message.byteValue(1); // NO_AUTO_START, no interactive auth
        message.u32(payload.length);message.u32(serial);message.u32(fields.length);message.raw(fields);message.align(8);message.raw(payload);
        write(ByteBuffer.wrap(message.bytes()),deadline);
        for(int seen=0;seen<=MAX_SIGNALS;seen++){
            Message reply=receive(deadline);if(reply.type()==4)continue;
            require((reply.type()==2||reply.type()==3)&&reply.replySerial()==serial&&expectedSender.equals(reply.sender()),"Actual manager reply sender/serial differs");
            if(reply.type()==3)throw new IOException("Actual manager rejected "+member+": "+reply.errorName());
            return reply;
        }
        throw new IOException("Actual manager signal queue exceeds bounded observation");
    }
    private record Message(int type,int replySerial,String sender,String signature,String errorName,byte[] bytes,int bodyStart,ByteOrder order){Reader bodyReader(){return new Reader(bytes,bodyStart,bytes.length,order);}}
    private Message receive(long deadline) throws IOException {
        byte[] fixed=read(16,deadline);ByteOrder order=fixed[0]=='l'?ByteOrder.LITTLE_ENDIAN:fixed[0]=='B'?ByteOrder.BIG_ENDIAN:null;
        require(order!=null&&fixed[3]==1,"Actual D-Bus protocol version or byte order differs");int type=fixed[1]&255;require(type>=1&&type<=4,"Actual D-Bus message type differs");
        ByteBuffer h=ByteBuffer.wrap(fixed).order(order);long bodyLength=Integer.toUnsignedLong(h.getInt(4)),serial=Integer.toUnsignedLong(h.getInt(8)),headerLength=Integer.toUnsignedLong(h.getInt(12));
        long bodyStart=(16+headerLength+7)&~7L,total=bodyStart+bodyLength;require(serial!=0&&total>=16&&total<=MAX_MESSAGE,"Actual D-Bus message extent exceeds control bound");
        byte[] bytes=Arrays.copyOf(fixed,(int)total),rest=read((int)total-16,deadline);System.arraycopy(rest,0,bytes,16,rest.length);
        Reader fields=new Reader(bytes,16,(int)(16+headerLength),order);Set<Integer> encountered=new HashSet<>();int replySerial=0;String sender=null,signature="",errorName=null;
        while(fields.remaining()>0){
            fields.align(8);int field=fields.byteValue();String sig=fields.signature();require(encountered.add(field),"Duplicate actual D-Bus header field");
            switch(field){
                case 1 -> {require(sig.equals("o"),"D-Bus path field type differs");fields.string();}
                case 2,3,6 -> {require(sig.equals("s"),"D-Bus routing field type differs");fields.string();}
                case 4 -> {require(sig.equals("s"),"D-Bus error field type differs");errorName=fields.string();}
                case 5 -> {require(sig.equals("u"),"D-Bus reply serial field type differs");replySerial=(int)fields.u32();}
                case 7 -> {require(sig.equals("s"),"D-Bus sender field type differs");sender=fields.string();}
                case 8 -> {require(sig.equals("g"),"D-Bus signature field type differs");signature=fields.signature();}
                case 9 -> {require(sig.equals("u")&&fields.u32()==0,"Unexpected Unix descriptor transfer");}
                default -> throw new IOException("Actual D-Bus header field is outside admitted protocol");
            }
        }
        fields.end();for(int p=(int)(16+headerLength);p<bodyStart;p++)require(bytes[p]==0,"Nonzero D-Bus header padding");
        require(type==4||sender!=null,"Actual D-Bus reply sender unavailable");return new Message(type,replySerial,sender,signature,errorName,bytes,(int)bodyStart,order);
    }
    private static String stringReply(Message message,String signature) throws IOException {require(signature.equals(message.signature()),"Actual manager return type differs");Reader r=message.bodyReader();String s=r.string();r.end();return s;}
    private static long unsignedReply(Message message) throws IOException {require("u".equals(message.signature()),"Actual bus identity return type differs");Reader r=message.bodyReader();long p=r.u32();r.end();return p;}
    private static String property(String name,String signature,Reader r) throws IOException {
        if(name.equals("OpenFile")){
            require(signature.equals("a(sst)"),"Actual manager OpenFile type differs");List<String> files=new ArrayList<>();int end=r.arrayEnd(8);
            while(r.position()<end){r.align(8);files.add(r.string()+":"+r.string()+":"+Long.toUnsignedString(r.u64()));}
            require(r.position()==end,"Actual manager descriptor population differs");return String.join(" ",files);
        }
        if(name.equals("InvocationID")){require(signature.equals("ay"),"Actual invocation property type differs");byte[] bytes=r.byteArray();require(bytes.length==16,"Actual invocation identity extent differs");return HexFormat.of().formatHex(bytes);}
        if(Set.of("BindsTo","After","ReadWritePaths").contains(name)){require(signature.equals("as"),"Actual manager string array type differs");return String.join(" ",r.strings());}
        if(name.equals("BindPaths")){
            require(signature.equals("a(ssbt)"),"Actual manager BindPaths type differs");List<String> paths=new ArrayList<>();int end=r.arrayEnd(8);
            while(r.position()<end){r.align(8);String from=r.string(),to=r.string();boolean ignored=r.bool();long flags=r.u64();require(!ignored,"Actual manager bind path can be silently omitted");paths.add(from+":"+to+":"+Long.toUnsignedString(flags));}
            require(r.position()==end,"Actual manager BindPaths array length differs");return String.join(" ",paths);
        }
        if(Set.of("CapabilityBoundingSet","AmbientCapabilities","RestrictNamespaces").contains(name)){
            require(signature.equals("t"),"Actual manager mask property type differs");long mask=r.u64();
            if(name.equals("RestrictNamespaces"))return mask==0?"yes":Long.toUnsignedString(mask);
            return mask==0?"":Long.toUnsignedString(mask);
        }
        String expected=STRING_PROPERTIES.contains(name)?"s":BOOL_PROPERTIES.contains(name)?"b":UINT32_PROPERTIES.contains(name)?"u":INT32_PROPERTIES.contains(name)?"i":UINT64_PROPERTIES.contains(name)?"t":"";
        require(signature.equals(expected),"Actual manager property wire type differs: "+name);
        return switch(signature){
            case "s" -> r.string();
            case "b" -> r.bool()?"yes":"no";
            case "u" -> Long.toUnsignedString(r.u32());
            case "i" -> Integer.toString((int)r.u32());
            case "t" -> Long.toUnsignedString(r.u64());
            default -> throw new IOException("Actual manager property type unsupported: "+name);
        };
    }

    private static final class Writer {
        private static final class Buffer extends ByteArrayOutputStream {
            void patch32(int at,int value){for(int i=0;i<4;i++)buf[at+i]=(byte)(value>>>(8*i));}
        }
        final Buffer bytes=new Buffer();
        void align(int n){while((bytes.size()&(n-1))!=0)bytes.write(0);}
        void byteValue(int b){bytes.write(b);}
        void u32(long n){align(4);for(int i=0;i<4;i++)byteValue((int)(n>>>(i*8)));}
        void u64(long n){align(8);for(int i=0;i<8;i++)byteValue((int)(n>>>(i*8)));}
        void string(String s){byte[] value=s.getBytes(StandardCharsets.UTF_8);u32(value.length);raw(value);byteValue(0);}
        void array(int elementAlignment,Runnable values){align(4);int marker=bytes.size();u32(0);align(elementAlignment);int begin=bytes.size();values.run();bytes.patch32(marker,bytes.size()-begin);}
        void strings(List<String> values){array(4,()->values.forEach(this::string));}
        void property(String name,String sig,Runnable value){align(8);string(name);signature(sig);value.run();}
        void signature(String s){byte[] value=s.getBytes(StandardCharsets.US_ASCII);byteValue(value.length);raw(value);byteValue(0);}
        void field(int code,String sig,String value){align(8);byteValue(code);signature(sig);if(sig.equals("g"))signature(value);else string(value);}
        void raw(byte[] value){bytes.writeBytes(value);}
        byte[] bytes(){return bytes.toByteArray();}
    }
    private static final class Reader {
        final byte[] bytes;final int end;final ByteOrder order;int p;
        Reader(byte[] bytes,int p,int end,ByteOrder order){this.bytes=bytes;this.p=p;this.end=end;this.order=order;}
        int position(){return p;}int remaining(){return end-p;}
        void need(int n) throws IOException {require(n>=0&&n<=remaining(),"Actual D-Bus field exceeds bounded message");}
        void align(int n) throws IOException {while((p&(n-1))!=0)require(byteValue()==0,"Nonzero D-Bus alignment padding");}
        int byteValue() throws IOException {need(1);return bytes[p++]&255;}
        long u32() throws IOException {align(4);need(4);long n=Integer.toUnsignedLong(ByteBuffer.wrap(bytes,p,4).order(order).getInt());p+=4;return n;}
        long u64() throws IOException {align(8);need(8);long n=ByteBuffer.wrap(bytes,p,8).order(order).getLong();p+=8;return n;}
        boolean bool() throws IOException {long n=u32();require(n==0||n==1,"Invalid actual D-Bus boolean");return n==1;}
        String string() throws IOException {long n=u32();require(n<remaining(),"Actual D-Bus string extent differs");return text((int)n,StandardCharsets.UTF_8);}
        String signature() throws IOException {int n=byteValue();return text(n,StandardCharsets.US_ASCII);}
        String text(int n,java.nio.charset.Charset charset) throws IOException {need(n+1);String value;try{value=charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes,p,n)).toString();}catch(CharacterCodingException ex){throw new IOException("Actual D-Bus text encoding invalid",ex);}p+=n;require(byteValue()==0&&value.indexOf(0)<0,"Actual D-Bus string terminator differs");return value;}
        int arrayEnd(int alignment) throws IOException {long n=u32();align(alignment);require(n<=remaining(),"Actual D-Bus array exceeds control bound");return p+(int)n;}
        byte[] byteArray() throws IOException {int stop=arrayEnd(1);byte[] result=Arrays.copyOfRange(bytes,p,stop);p=stop;return result;}
        List<String> strings() throws IOException {int stop=arrayEnd(4);List<String> result=new ArrayList<>();while(p<stop)result.add(string());require(p==stop,"Actual D-Bus array length differs");return result;}
        void end() throws IOException {require(p==end,"Unexpected remaining D-Bus response bytes");}
    }
    private static long deadline(){return System.nanoTime()+CALL_NS;}
    private static void waitReady(Selector selector,SocketChannel socket,int operation,long deadline) throws IOException {
        long remaining=deadline-System.nanoTime();require(remaining>0,"Actual system manager channel deadline exceeded");SelectionKey key=socket.keyFor(selector);require(key!=null&&key.isValid(),"Actual manager channel closed");key.interestOps(operation);selector.select(Math.max(1,(remaining+999_999)/1_000_000));selector.selectedKeys().clear();key.interestOps(0);
    }
    private void write(ByteBuffer bytes,long deadline) throws IOException {while(bytes.hasRemaining()){require(deadline-System.nanoTime()>0,"Actual manager write deadline exceeded");if(socket.write(bytes)==0)waitReady(selector,socket,SelectionKey.OP_WRITE,deadline);}}
    private byte[] read(int n,long deadline) throws IOException {require(n>=0&&n<=MAX_MESSAGE,"Actual manager read extent differs");ByteBuffer out=ByteBuffer.allocate(n);while(out.hasRemaining()){require(deadline-System.nanoTime()>0,"Actual manager read deadline exceeded");int result=socket.read(out);require(result>=0,"Actual manager channel ended");if(result==0)waitReady(selector,socket,SelectionKey.OP_READ,deadline);}return out.array();}
    private String authLine(long deadline) throws IOException {ByteArrayOutputStream result=new ByteArrayOutputStream();for(int i=0;i<256;i++){int b=read(1,deadline)[0]&255;if(b=='\r'){require(read(1,deadline)[0]=='\n',"Actual D-Bus auth delimiter differs");return result.toString(StandardCharsets.US_ASCII);}require(b>=32&&b<=126,"Actual D-Bus auth bytes invalid");result.write(b);}throw new IOException("Actual D-Bus auth reply exceeds bound");}
    private static boolean uniqueName(String s){return s.matches(":[0-9]+(?:\\.[0-9]+)+");}
    private static void unitName(String s) throws IOException {require(s!=null&&s.matches("[A-Za-z0-9_.@-]+\\.(service|slice)"),"Actual manager unit name outside admitted grammar");}
    private static String effectiveUid() throws IOException {try(var in=Files.newInputStream(Path.of("/proc/self/status"))){byte[] bytes=in.readNBytes(16_385);require(bytes.length<=16_384,"Actual process credential extent exceeds bound");String[] fields=new String(bytes,StandardCharsets.UTF_8).lines().filter(line->line.startsWith("Uid:")).findFirst().orElseThrow(()->new IOException("Actual process UID unavailable")).substring(4).strip().split("\\s+");require(fields.length==4&&fields[1].matches("[0-9]+"),"Actual effective UID unavailable");return fields[1];}}
    private static String pidOneGeneration() throws IOException {try(var in=Files.newInputStream(Path.of("/proc/1/stat"))){byte[] b=in.readNBytes(16_385);require(b.length<=16_384,"Actual manager stat exceeds bound");String s=new String(b,StandardCharsets.UTF_8);int end=s.lastIndexOf(')');require(end>0&&s.startsWith("1 ("),"Actual manager PID stat invalid");String[] fields=s.substring(end+2).strip().split("\\s+");require(fields.length>19&&fields[19].matches("[0-9]+"),"Actual manager generation unavailable");return fields[19];}}
    private static Map<String,Object> managerImage() throws IOException {
        Path path=Path.of("/proc/1/exe").toRealPath();Map<String,Object> a=Files.readAttributes(path,"unix:uid,mode,dev,ino",LinkOption.NOFOLLOW_LINKS);int mode=((Number)a.get("mode")).intValue();
        require(path.getFileName().toString().equals("systemd")&&((Number)a.get("uid")).intValue()==0&&(mode&0170000)==0100000&&(mode&0022)==0&&Files.isExecutable(path),"Actual PID 1 systemd image identity unavailable");
        return Json.obj("path",path.toString(),"dev",String.valueOf(a.get("dev")),"ino",String.valueOf(a.get("ino")),"mode",Integer.toOctalString(mode));
    }
    private static Map<String,Object> protectedEndpoint() throws IOException {
        for(Path directory:List.of(Path.of("/run"),SOCKET.getParent())){
            require(directory.equals(directory.toRealPath()),"Actual system bus directory path redirected");Map<String,Object> a=Files.readAttributes(directory,"unix:uid,mode",LinkOption.NOFOLLOW_LINKS);int mode=((Number)a.get("mode")).intValue();
            require(((Number)a.get("uid")).intValue()==0&&(mode&0170000)==0040000&&(mode&0022)==0,"Actual system bus directory is not protected");
        }
        Map<String,Object> info=Files.readAttributes(SOCKET,"unix:uid,mode,dev,ino",LinkOption.NOFOLLOW_LINKS);int mode=((Number)info.get("mode")).intValue();
        require(((Number)info.get("uid")).intValue()==0&&(mode&0170000)==0140000,"Actual root-owned system bus socket unavailable");
        return Json.obj("uid",String.valueOf(info.get("uid")),"mode",Integer.toOctalString(mode),"dev",String.valueOf(info.get("dev")),"ino",String.valueOf(info.get("ino")));
    }
    private static void require(boolean condition,String reason) throws IOException {if(!condition)throw new IOException(reason);}
    @Override public synchronized void close() throws IOException {if(closed)return;closed=true;try{socket.close();}finally{selector.close();}}
}
