package aic;

import java.io.*;
import java.net.*;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import javax.net.ssl.*;

/** Compiler-domain TLS and single POST adapter; the guard relay transports only TLS bytes. */
final class R8LinuxModelWorker implements AutoCloseable {
    static final String SOCKET_NAME=".aic-model-relay";
    static final int SEND=1,RECEIVE=2,CLOSE_NETWORK=3,TERMINAL=4;
    static final int CHUNK=16384,MAX_HEADER=65536,MAX_TERMINAL=65536;
    private final Path socketPath;
    private final R8ModelBrokerProvider.LogicalSpec spec;
    private final R8ModelTransport.Purpose purpose;
    private final R8ModelTransport.SecretAccess secret;
    private volatile SocketChannel local;
    private volatile boolean stopped;

    private R8LinuxModelWorker(Path path,R8ModelBrokerProvider.LogicalSpec spec,R8ModelTransport.Purpose purpose,R8ModelTransport.SecretAccess secret){
        this.socketPath=path;this.spec=spec;this.purpose=purpose;this.secret=secret;
    }
    static R8LinuxModelWorker begin(Path root,R8ModelBrokerProvider.LogicalSpec spec,R8ModelTransport.Purpose purpose,R8ModelTransport.SecretAccess secret){
        var worker=new R8LinuxModelWorker(root.resolve(SOCKET_NAME),spec,purpose,secret);
        Thread thread=new Thread(worker::run,"aic-guarded-model-transport");thread.setDaemon(true);thread.start();
        return worker;
    }
    private R8ModelBrokerProvider.NetworkAllowance allowance(){
        return purpose==R8ModelTransport.Purpose.COUNT_INPUT_TOKENS?spec.count():spec.generation();
    }
    private void run(){
        try(R8ModelTransport.Credential credential=R8ModelTransport.Credential.acquire(secret);
            SocketChannel channel=SocketChannel.open(StandardProtocolFamily.UNIX)){
            local=channel;if(stopped)return;
            byte[] body=spec.request().body(purpose);
            if(R8ModelTransport.containsSecret(body,credential,false))return;
            channel.connect(UnixDomainSocketAddress.of(socketPath));
            DataInputStream input=new DataInputStream(Channels.newInputStream(channel));
            DataOutputStream output=new DataOutputStream(Channels.newOutputStream(channel));
            byte[] handoff=Json.bytes(Json.obj("dispatch_id",allowance().dispatchId(),"purpose",purpose.name(),
                    "body_sha256",Archive.sha256(body),"body_bytes",Long.toString(body.length)));
            output.writeInt(handoff.length);output.write(handoff);output.flush();
            int addressSize=input.readInt();if(addressSize!=4&&addressSize!=16)return;
            byte[] address=input.readNBytes(addressSize);if(address.length!=addressSize)return;
            Tunnel tunnel=new Tunnel(input,output,InetAddress.getByAddress("api.openai.com",address));
            Response result=post(tunnel,credential,body,allowance().bodyCap());
            if(!tunnel.networkClosed)tunnel.close();
            byte[] raw=result.body.toByteArray();
            boolean unsafe=R8ModelTransport.containsSecret(raw,credential,!result.full);
            if(unsafe)raw=new byte[0];
            String requestId=R8ModelTransport.safeRequestId(result.requestId,credential);
            byte[] receipt=Json.bytes(Json.obj("http_status",result.status,"provider_request_id",requestId,
                    "body_bytes_handed",Long.toString(result.handed),"body_bytes_received",Long.toString(result.body.size()),
                    "full_body",result.full,"secret_detected",unsafe,"known_limit",result.limit,
                    "completed_at",result.full?Instant.now().toString():null,"raw_present",!unsafe));
            output.writeInt(TERMINAL);output.writeInt(receipt.length);output.write(receipt);
            output.writeInt(raw.length);output.write(raw);output.flush();
        }catch(IOException|RuntimeException failure){/* Guard independently observes incomplete/unknown terminal. */}
        finally{local=null;}
    }
    private static final class Response {
        Integer status;String requestId;long handed;boolean full,limit;
        final ByteArrayOutputStream body=new ByteArrayOutputStream();
    }
    private Response post(Tunnel tunnel,R8ModelTransport.Credential credential,byte[] request,int cap){
        Response result=new Response();
        try(SSLSocket tls=(SSLSocket)((SSLSocketFactory)SSLSocketFactory.getDefault()).createSocket(tunnel,"api.openai.com",443,true)){
            SSLParameters params=tls.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(List.of(new SNIHostName("api.openai.com")));params.setApplicationProtocols(new String[]{"http/1.1"});
            tls.setSSLParameters(params);tls.startHandshake();
            String alpn=tls.getApplicationProtocol();if(!alpn.isEmpty()&&!alpn.equals("http/1.1"))throw new IOException("Unexpected TLS protocol");
            OutputStream out=tls.getOutputStream();
            String path=URI.create(R8ModelTransport.endpoint(purpose)).getRawPath();
            byte[] headers=("POST "+path+" HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Length: "+request.length+"\r\nAuthorization: "+credential.header()+"\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            try{out.write(headers);}finally{Arrays.fill(headers,(byte)0);}
            for(int offset=0;offset<request.length;){
                int n=Math.min(CHUNK,request.length-offset);out.write(request,offset,n);offset+=n;result.handed=offset;
            }
            out.flush();readResponse(new BufferedInputStream(tls.getInputStream(),CHUNK),result,cap);
        }catch(IOException|RuntimeException incomplete){/* unobserved response completion preserved */}
        return result;
    }
    private static String line(InputStream in,int[] remaining)throws IOException{
        ByteArrayOutputStream line=new ByteArrayOutputStream();
        while(remaining[0]-->0){
            int c=in.read();if(c<0||c==0||c=='\n')throw new IOException("Invalid HTTP line");
            if(c=='\r'){if(remaining[0]--<=0||in.read()!='\n')throw new IOException("Invalid HTTP delimiter");return line.toString(StandardCharsets.ISO_8859_1);}
            line.write(c);
        }
        throw new IOException("HTTP header bound");
    }
    private static Map<String,List<String>> headers(InputStream in,int[] remaining)throws IOException{
        Map<String,List<String>> fields=new HashMap<>();
        while(true){
            String line=line(in,remaining);if(line.isEmpty())return fields;
            int i=line.indexOf(':');if(i<=0||!line.substring(0,i).matches("[A-Za-z0-9!#$%&'*+.^_`|~-]+"))throw new IOException("Invalid HTTP field");
            String key=line.substring(0,i).toLowerCase(Locale.ROOT),value=line.substring(i+1).trim();
            fields.computeIfAbsent(key,k->new ArrayList<>()).add(value);
        }
    }
    private static String one(Map<String,List<String>> fields,String key)throws IOException{
        List<String> values=fields.get(key);if(values==null)return null;
        if(values.size()!=1)throw new IOException("Ambiguous HTTP field");return values.get(0);
    }
    private static void readResponse(InputStream in,Response result,int cap)throws IOException{
        int[] remaining={MAX_HEADER};
        String status=line(in,remaining);
        if(!status.matches("HTTP/1\\.[01] [1-5][0-9]{2}( .*)?"))throw new IOException("Invalid HTTP status");
        result.status=Integer.valueOf(status.substring(9,12));if(result.status<200)throw new IOException("Unexpected interim response");
        Map<String,List<String>> fields=headers(in,remaining);result.requestId=one(fields,"x-request-id");
        String encoding=one(fields,"content-encoding"),length=one(fields,"content-length"),transfer=one(fields,"transfer-encoding");
        if(encoding!=null&&!encoding.equalsIgnoreCase("identity"))throw new IOException("Unsupported HTTP body encoding");
        if(length!=null&&transfer!=null)throw new IOException("Ambiguous HTTP framing");
        if(length!=null){
            if(!length.matches("[0-9]{1,19}"))throw new IOException("Invalid HTTP extent");
            long count=Long.parseLong(length);if(count>cap){result.limit=true;return;}
            readBytes(in,result,Math.toIntExact(count));result.full=true;
        }else if(transfer!=null&&transfer.equalsIgnoreCase("chunked")){
            while(true){
                String chunk=line(in,remaining);int extension=chunk.indexOf(';');if(extension>=0)chunk=chunk.substring(0,extension);
                if(!chunk.matches("[0-9A-Fa-f]{1,15}"))throw new IOException("Invalid HTTP chunk");
                long count=Long.parseLong(chunk,16);if(count==0){headers(in,remaining);result.full=true;return;}
                if(count>cap-result.body.size()){result.limit=true;return;}
                readBytes(in,result,Math.toIntExact(count));if(in.read()!='\r'||in.read()!='\n')throw new IOException("Invalid HTTP chunk delimiter");
            }
        }else if(result.status==204||result.status==304)result.full=true;
        else throw new IOException("No independently delimited HTTP body");
    }
    private static void readBytes(InputStream in,Response result,int count)throws IOException{
        byte[] buffer=new byte[Math.min(CHUNK,Math.max(count,1))];
        while(count>0){int read=in.read(buffer,0,Math.min(count,buffer.length));if(read<=0)throw new EOFException();result.body.write(buffer,0,read);count-=read;}
    }
    /** Layered JSSE socket; all encrypted transport goes through the measured relay. */
    private static final class Tunnel extends Socket {
        private final DataInputStream input;private final DataOutputStream output;private final InetAddress address;
        private boolean networkClosed;private int timeout;
        Tunnel(DataInputStream input,DataOutputStream output,InetAddress address){this.input=input;this.output=output;this.address=address;}
        @Override public boolean isConnected(){return true;}@Override public boolean isBound(){return true;}
        @Override public boolean isClosed(){return networkClosed;}@Override public int getPort(){return 443;}
        @Override public InetAddress getInetAddress(){return address;}
        @Override public SocketAddress getRemoteSocketAddress(){return new InetSocketAddress(address,443);}
        @Override public void setSoTimeout(int value){timeout=value;}@Override public int getSoTimeout(){return timeout;}
        @Override public void setTcpNoDelay(boolean enabled){}@Override public boolean getTcpNoDelay(){return true;}
        @Override public void connect(SocketAddress ignored)throws IOException{throw new IOException("Direct model connection prohibited");}
        @Override public void connect(SocketAddress ignored,int timeout)throws IOException{throw new IOException("Direct model connection prohibited");}
        @Override public InputStream getInputStream(){return in;}
        @Override public OutputStream getOutputStream(){return out;}
        private final InputStream in=new InputStream(){
            @Override public int read()throws IOException{byte[] one=new byte[1];return read(one,0,1)<0?-1:Byte.toUnsignedInt(one[0]);}
            @Override public int read(byte[] target,int offset,int count)throws IOException{
                Objects.checkFromIndexSize(offset,count,target.length);if(count==0)return 0;
                synchronized(Tunnel.this){
                    if(networkClosed)return -1;
                    int n=Math.min(CHUNK,count);output.writeInt(RECEIVE);output.writeInt(n);output.flush();
                    int actual=input.readInt();if(actual==-1)return -1;if(actual<=0||actual>n)throw new IOException("Guarded receive unavailable");
                    input.readFully(target,offset,actual);return actual;
                }
            }
        };
        private final OutputStream out=new OutputStream(){
            @Override public void write(int b)throws IOException{write(new byte[]{(byte)b});}
            @Override public void write(byte[] source,int offset,int count)throws IOException{
                Objects.checkFromIndexSize(offset,count,source.length);
                synchronized(Tunnel.this){
                    if(networkClosed)throw new IOException("Guarded network closed");
                    while(count>0){int n=Math.min(CHUNK,count);output.writeInt(SEND);output.writeInt(n);output.write(source,offset,n);output.flush();
                        if(input.readInt()!=n)throw new IOException("Guarded send unavailable");offset+=n;count-=n;}
                }
            }
        };
        @Override public synchronized void close()throws IOException{
            if(networkClosed)return;
            output.writeInt(CLOSE_NETWORK);output.flush();
            if(input.readInt()!=0)throw new IOException("Guarded close unavailable");networkClosed=true;
        }
        @Override public void shutdownOutput()throws IOException{close();}
        @Override public void shutdownInput()throws IOException{close();}
    }
    @Override public void close(){stopped=true;SocketChannel channel=local;if(channel!=null)try{channel.close();}catch(IOException ignored){}}
}
