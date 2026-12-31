package aic;

import aic.R8GuardChannel.Ref;
import aic.R8ManagedMeter.CounterKey;
import aic.R8ManagedMeter.Metric;
import aic.R8NativeLedgerBootstrap.Region;
import aic.R8NativeLedgerBootstrap.TableGrant;
import aic.R8NativeLedgerReservationAccess.Access;
import aic.R8NativeLedgerReservationAccess.Span;
import aic.R8NativeSidecars.RecordImage;
import aic.R8ProtectedNativeManagedPlan.*;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

/** Lease-local transaction producer for the real shared Linux common ledger. */
final class R8LinuxRuntimeTransactions implements R8NativeManagedLedgerBacking.RuntimeTransactions {
    interface LiveExitReader {
        byte[] read(long address,int bytes)throws IOException;
        String maps()throws IOException;
        void compareAndWrite(long address,byte[] expected,byte[] update)throws IOException;
    }
    private record Word(Span span,long before,long after){}
    private record Counters(Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,long steps,long processes,long children,List<Word> writes){}
    private final R8LinuxStartupCoordinator.Local local;
    private final R8GuardSupervisor supervisor;
    private final Binding binding;
    private final LeaseIdentity lease;
    private final R8LinuxProtectedMapping mapping;
    private final R8NativeLedgerBootstrap.Admission admission;
    private final List<R8EffectBroker.FileAllowance> fileAllowances;
    private final Map<String,Long> commonBounds;
    private final R8SymbolJson.Checkpoint startupCheck;
    private final Map<Ref,Receipt> receipts=new LinkedHashMap<>();
    private final Map<Ref,NativeCapture> captures=new LinkedHashMap<>();
    private R8NativeLocalLedgerReservation.Result reserved;
    private R8LinuxInstalledRuntimeTables.Material tables;
    private R8NativeReceiptRetention retention;
    private R8LinuxPrivateReceiptDrain privateDrain;
    private R8LinuxOutcomeDrain outcomeDrain;
    private R8LinuxStartupCoordinator.Target target;
    private int privateAcknowledgements;
    private Ref terminalBoundary,actorHistory,liveReceiptCapture;
    private Receipt observed,settlement;
    private boolean observedConsumed,unknown,retired,liveCaptureAttempted;

    R8LinuxRuntimeTransactions(R8LinuxStartupCoordinator.Local local,List<R8EffectBroker.FileAllowance> actualFiles,Map<String,Long> commonBounds,R8SymbolJson.Checkpoint check){
        this.local=Objects.requireNonNull(local);supervisor=local.supervisor();binding=local.binding();lease=local.lease();
        mapping=((R8NativeMappedLedgerFactory.LinuxView)local.mapping().localView()).actual();admission=local.ledger().result().admission();
        fileAllowances=List.copyOf(actualFiles);this.commonBounds=Map.copyOf(commonBounds);startupCheck=Objects.requireNonNull(check);
    }
    synchronized void bindTables(R8LinuxInstalledRuntimeTables.Material actual,R8LinuxStartupCoordinator.Target startupTarget){require(tables==null&&actual!=null&&startupTarget.local()==local,"Actual Linux runtime tables already bound or foreign");tables=actual;retention=actual.retention();outcomeDrain=new R8LinuxOutcomeDrain(local,actual,startupTarget);privateDrain=new R8LinuxPrivateReceiptDrain(local,actual,startupTarget,outcomeDrain,startupCheck);}
    synchronized void bindRetention(R8NativeReceiptRetention actual){require(retention==null&&actual!=null,"Actual Linux receipt retention already bound");retention=actual;}
    @Override public synchronized void attach(LeaseIdentity actual,Binding requested,R8NativeLocalLedgerReservation.Result reservation){
        own(actual);require(binding.equals(requested)&&reserved==null,"Actual Linux native reservation already attached or foreign");reservation.verify(lease,binding,reservation.receipt(),supervisor);reserved=reservation;
    }

    /** Before the actual exit syscall, retain still-resident receipt and CallPlan bytes. A partial capture never acknowledges a ticket. */
    synchronized int drainAtStop(LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        require(tables!=null&&reserved!=null&&!unknown&&!liveCaptureAttempted,"Actual live Linux receipt drain unavailable");
        try{int outcomes=outcomeDrain.drain(reader,false),receipts=privateDrain.drain(reader,false);privateAcknowledgements=Math.addExact(privateAcknowledgements,receipts);return Math.addExact(outcomes,receipts);}catch(IOException|RuntimeException failure){holdFailure();throw guardFailure("Actual Linux live evidence drain unresolved",failure);}
    }
    synchronized void captureBeforeExit(LiveExitReader reader)throws R8ExecutionGuard.GuardFailure{
        require(!liveCaptureAttempted&&tables!=null&&reserved!=null&&!unknown,"Actual live Linux receipt capture unavailable or repeated");liveCaptureAttempted=true;
        try{
            outcomeDrain.drain(reader,true);privateAcknowledgements=Math.addExact(privateAcknowledgements,privateDrain.drain(reader,true));
            var grant=tables.targetGrant();var prepared=grant.prepared();byte[] directory=readLive(reader,grant.directory().longValueExact(),prepared.directory().bytes());
            byte[] rows=readLive(reader,grant.records().longValueExact(),prepared.records().bytes());byte[] log=readLive(reader,grant.retention().longValueExact(),prepared.retention().bytes());
            String firstMaps=reader.maps();List<Map<String,Object>> plans=new ArrayList<>();int stride=Math.toIntExact(R8NativePrivateReceipts.recordBytes(1));
            for(int offset=0;offset<rows.length;offset+=stride){
                startupCheck.check();byte[] row=Arrays.copyOfRange(rows,offset,offset+stride);if(zero(row))continue;
                BigInteger address=R8NativeReceiptRetention.read(row,216);if(address.signum()==0)continue;
                long at=address.longValueExact();String readonly=readonlyMapping(firstMaps,at,R8NativeHelperPlans.CALL_PLAN_BYTES);byte[] plan=readLive(reader,at,R8NativeHelperPlans.CALL_PLAN_BYTES);
                if(!Arrays.equals(plan,readLive(reader,at,R8NativeHelperPlans.CALL_PLAN_BYTES)))throw unavailable("Actual immutable private CallPlan bytes changed during protected exit capture");
                Ref bytes=supervisor.retainNativeWitnessBytes("linux-native-private-call-plan-at-exit","application/octet-stream",plan);
                plans.add(Json.obj("row_ordinal",Long.toString(offset/stride),"ticket_id",R8NativeReceiptRetention.read(row,0).toString(),"row_generation",R8NativeReceiptRetention.read(row,8).toString(),"call_plan_address",address.toString(),"readonly_mapping",readonly,"actual_bytes_ref",bytes.wire(),"actual_row_sha256",Archive.sha256(row)));
            }
            require(firstMaps.equals(reader.maps())&&Arrays.equals(directory,readLive(reader,grant.directory().longValueExact(),directory.length))&&Arrays.equals(rows,readLive(reader,grant.records().longValueExact(),rows.length))&&Arrays.equals(log,readLive(reader,grant.retention().longValueExact(),log.length)),"Actual stopped Linux private receipt population changed during capture");
            Ref directoryRef=supervisor.retainNativeWitnessBytes("linux-native-private-directory-at-exit","application/octet-stream",directory),rowsRef=supervisor.retainNativeWitnessBytes("linux-native-private-rows-at-exit","application/octet-stream",rows),logRef=supervisor.retainNativeWitnessBytes("linux-native-private-phase-log-at-exit","application/octet-stream",log);
            liveReceiptCapture=supervisor.retainMetadata("linux-native-private-call-live-exit-capture",Json.obj("kind","ACTUAL_LINUX_PRIVATE_CALL_LIVE_EXIT_CAPTURE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"target_grant_ref",grant.observed().wire(),"actual_directory_ref",directoryRef.wire(),"actual_rows_ref",rowsRef.wire(),"actual_phase_log_ref",logRef.wire(),"actual_plan_bytes",plans,"actual_complete_stopped_process_readback",true,"retention_acknowledgements_issued",privateAcknowledgements>0,"actual_retention_acknowledgement_count",Integer.toString(privateAcknowledgements)));
        }catch(IOException|RuntimeException failure){holdFailure();throw guardFailure("Actual Linux live-exit receipt capture unresolved",failure);}
    }
    private byte[] readLive(LiveExitReader reader,long address,long count)throws IOException{
        require(address>0&&count>0&&count<=binding.grant().profile().cap("artifact_bytes")&&count<=Integer.MAX_VALUE-8L,"Actual live protected read extent unavailable");byte[] result=new byte[Math.toIntExact(count)];
        for(int offset=0;offset<result.length;){startupCheck.check();int n=Math.min(65536,result.length-offset);byte[] block=reader.read(Math.addExact(address,offset),n);require(block.length==n,"Partial actual protected live read");System.arraycopy(block,0,result,offset,n);offset+=n;}return result;
    }
    private static String readonlyMapping(String maps,long address,long bytes){return maps.lines().filter(line->{String[] fields=line.trim().split("\\s+",6);if(fields.length<6||!Set.of("r--p","r-xp").contains(fields[1])||"0".equals(fields[4]))return false;String[] range=fields[0].split("-");if(range.length!=2)return false;long lo=Long.parseUnsignedLong(range[0],16),hi=Long.parseUnsignedLong(range[1],16);return lo>=0&&hi>lo&&address>=lo&&address<=hi&&bytes<=hi-address;}).findFirst().orElseThrow(()->unavailable("Actual private CallPlan address is outside a read-only loaded image mapping"));}

    synchronized R8NativeManagedLedgerBacking.LinuxTerminal terminal(R8LinuxStartupCoordinator.Target actual,Map<String,Object> exit,Map<String,Long> counters,Map<String,Long> files)throws R8ExecutionGuard.GuardFailure{
        require(!unknown&&observed==null&&target==null&&reserved!=null&&actual.local()==local&&actual.reservation().equals(reserved)&&tables!=null,"Actual Linux terminal managed scope unavailable");target=actual;
        try{
            Ref trace=Ref.read(exit.get("actual_trace_terminal_ref"));supervisor.verifyControllerNativeProof(trace);Map<String,Object> source=supervisor.readNativeAdmissionContent(trace);
            require(lease.leaseId().equals(source.get("lease_id"))&&lease.action().wire().equals(source.get("action_ref"))&&sameCounts(source.get("actual_cumulative_counters"),counters)&&sameCounts(source.get("actual_file_entries"),files),"Actual Linux terminal trace is not the admitted effect occurrence");
            Map<String,Object> kernel=new LinkedHashMap<>(exit);kernel.remove("actual_trace_terminal_ref");require(kernel.equals(source.get("actual_kernel_exit")),"Actual Linux terminal kernel wait status differs");
            terminalBoundary=supervisor.nativeActorAuthority().linuxTerminalBoundary(lease.operationId(),target.root(),trace);
            R8SymbolJson.Checkpoint check=terminalCheck();
            Map<Region,byte[]> initial=images(target.rootAccounting().after()),raw=readImages(check);
            verifyImmutableGeometry(initial,raw);
            Counters result=observeCounters(initial,raw,counters,files);
            Ref outcomeRef=outcomeDrain.terminalEvidence();supervisor.verifyControllerNativeProof(outcomeRef);Map<String,Object> outcome=supervisor.readNativeAdmissionContent(outcomeRef);
            RecordImage actualRoot=row("LedgerDirectoryPrefix",raw,admission.ledger(),0);
            require("ACTUAL_LINUX_NATIVE_OUTCOME_TERMINAL".equals(outcome.get("kind"))&&lease.leaseId().equals(outcome.get("lease_id"))&&lease.operationId().equals(outcome.get("operation_id"))&&Boolean.TRUE.equals(outcome.get("actual_complete_prefix"))&&Long.toString(result.steps()).equals(outcome.get("actual_admitted_steps"))&&actualRoot.word("step_gate").toString().equals(outcome.get("actual_step_gate_word")),"Actual retained native outcomes differ from the terminal protected ledger");
            Map<Region,byte[]> finalImages=mutate(raw,result.writes(),"OBSERVE",check);
            Capture after=capture(finalImages,"OBSERVE",check);
            Map<String,Long> managedFiles=managedFiles(files),managedCounts=cumulative(result.counters()),common=new LinkedHashMap<>();
            for(String field:commonBounds.keySet()){Long spent=counters.get(field);require(spent!=null&&spent<=commonBounds.get(field),"Actual independently counted terminal field unavailable: "+field);common.put(field,spent);}
            // Every actual private-call row must either have durable acknowledgement or be affirmatively unused.
            // Unknown terminal receipt custody cannot yield a normal result.
            require(closePrivateReceipts(check),"Actual private-call receipt evidence remains unresolved");
            actorHistory=supervisor.nativeActorAuthority().reconcileLinuxTerminal(lease.operationId(),target.root(),terminalBoundary,result.processes(),result.children());
            Ref completed=supervisor.retainMetadata("linux-native-ledger-observed",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_LEDGER_OBSERVATION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_actor_history_ref",actorHistory.wire(),"actual_kernel_trace_ref",trace.wire(),"actual_root_accounting_ref",target.rootAccounting().completion().wire(),"before_snapshot_ref",target.rootAccounting().after().snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),"actual_step_decrement",Long.toString(result.steps())));
            observed=receipt(Transition.OBSERVE,lease.leaseId()+"-native-1",reserved.receipt(),target.rootAccounting().after().snapshotRef(),after.snapshotRef(),result.counters(),result.frames(),managedFiles,result.steps(),completed,false);
            return new R8NativeManagedLedgerBacking.LinuxTerminal(observed.evidence(),common,managedCounts,managedFiles,Json.obj("actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_actor_history_ref",actorHistory.wire(),"actual_native_ledger_observation_ref",observed.evidence().wire(),"actual_live_receipt_capture_ref",liveReceiptCapture==null?null:liveReceiptCapture.wire(),"actual_outcome_terminal_ref",outcomeRef.wire(),"actual_managed_resource_denial",outcomeDrain.resourceDenial(),"actual_step_denial_detected_mono_ns",outcomeDrain.denialDetectedMonoNs()<0?null:Long.toString(outcomeDrain.denialDetectedMonoNs())),true);
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure();throw guardFailure("Actual Linux protected terminal managed observation unresolved",failure);}
    }

    private boolean closePrivateReceipts(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        var p=tables.receiptPrepared();byte[] directory=terminalBytes(p.directory(),check),rows=terminalBytes(p.records(),check),phase=terminalBytes(p.retention(),check);
        if(liveReceiptCapture==null){retainPartial(directory,rows,phase,"Live exit receipt evidence unavailable");return false;}
        Map<String,Object> capture=supervisor.readNativeAdmissionContent(liveReceiptCapture);
        if(!Arrays.equals(directory,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_directory_ref"))))||!Arrays.equals(rows,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_rows_ref"))))||!Arrays.equals(phase,supervisor.readNativeAdmissionBytes(Ref.read(capture.get("actual_phase_log_ref"))))){retainPartial(directory,rows,phase,"Native receipt bytes changed after live exit capture");return false;}
        return retention.finishLinuxQuiescent(terminalBoundary,liveReceiptCapture,directory,rows,phase);
    }
    private byte[] terminalBytes(R8NativeReceiptBootstrap.Backing backing,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        Region region=new Region(backing.allocation(),backing.allocation().base(),backing.bytes());byte[] result=new byte[Math.toIntExact(backing.bytes())];for(int offset=0;offset<result.length;){check.check();int n=Math.min(65536,result.length-offset);byte[] actual=local.runtimeBackings().terminalRead(region,offset,n,terminalBoundary,check);System.arraycopy(actual,0,result,offset,n);offset+=n;}return result;
    }
    private void retainPartial(byte[] directory,byte[] rows,byte[] phase,String reason){Ref dir=supervisor.retainNativeWitnessBytes("linux-terminal-private-directory-partial","application/octet-stream",directory),records=supervisor.retainNativeWitnessBytes("linux-terminal-private-rows-partial","application/octet-stream",rows),log=supervisor.retainNativeWitnessBytes("linux-terminal-private-phase-partial","application/octet-stream",phase);supervisor.retainMetadata("linux-terminal-receipt-unresolved",Json.obj("kind","ACTUAL_LINUX_NATIVE_RECEIPT_CUSTODY_UNKNOWN","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"terminal_boundary_ref",terminalBoundary.wire(),"actual_directory_ref",dir.wire(),"actual_records_ref",records.wire(),"actual_phase_ref",log.wire(),"reason",reason));}

    private Counters observeCounters(Map<Region,byte[]> initial,Map<Region,byte[]> actual,Map<String,Long> kernel,Map<String,Long> files){
        Map<CounterKey,Amount> effective=new LinkedHashMap<>(reserved.receipt().counters());target.rootAccounting().leaseConsumed().forEach((key,used)->{Amount p=effective.get(key);require(p!=null&&p.held()>=used,"Actual root actor debit differs from reservation");effective.put(key,new Amount(p.held()-used,used,0,0));});
        Map<CounterKey,Long> external=new LinkedHashMap<>();for(Metric metric:Metric.values())if(kernel.containsKey(metric.field)&&binding.demand().containsKey(key(metric)))external.put(key(metric),kernel.get(metric.field));
        if(binding.demand().containsKey(key(Metric.TOTAL_FILE_COUNT))){long total=0;for(var file:fileAllowances){Long count=files.get(file.slotId());require(count!=null&&count>=0&&count<=file.maximumEntries(),"Actual trace file count outside reserved slot");total=Math.addExact(total,count);for(String root:file.coveringRoots())external.merge(new CounterKey(Metric.PER_PATH_FILE_COUNT,Objects.requireNonNull(binding.nativeRootScopes().get(root))),count,Math::addExact);}external.put(key(Metric.TOTAL_FILE_COUNT),total);}
        Map<CounterKey,Amount> amounts=new LinkedHashMap<>();Map<Worker,Amount> frames=new LinkedHashMap<>();List<Word> writes=new ArrayList<>();Region region=admission.counters().backing();long processes=-1,children=-1;
        List<CounterKey> ordered=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
        for(int i=0;i<ordered.size();i++){
            CounterKey key=ordered.get(i);CounterKey actualKey=key;int at=i*R8NativeSidecars.stride("BudgetCounterRecord");RecordImage old=row("BudgetCounterRecord",initial,region,at),seen=row("BudgetCounterRecord",actual,region,at);Amount prior=effective.getOrDefault(key,new Amount(0,0,0,0));
            require(n(seen,"unknown_hold")==n(old,"unknown_hold")&&prior.unknown()==0,"Actual terminal native counter has unresolved hold");long usedDelta=Math.subtractExact(n(seen,"used"),n(old,"used")),heldBaseline=Math.subtractExact(n(old,"reserved"),prior.held());
            if(key.metric().cumulative){
                require(usedDelta>=0,"Actual cumulative native meter regressed");long spent=Math.addExact(prior.spent(),usedDelta);
                if(external.containsKey(key)){long actualSpent=external.get(key);require(actualSpent>=spent,"Native cumulative effect exceeds independently observed physical effect");spent=actualSpent;}
                if(key.metric().actorMetric())require(usedDelta==0,"Actual Linux single-root trace disagrees with native actor start count");
                long bound=Math.addExact(prior.held(),prior.spent());require(spent<=bound,"Actual native cumulative consumption exceeded lease");long held=bound-spent;
                long expectedUsed=Math.addExact(n(old,"used"),spent-prior.spent()),expectedReserved=Math.addExact(heldBaseline,held);
                require(n(seen,"reserved")>=expectedReserved,"Actual native execution released unexplained cumulative hold");
                addWord(writes,region,at,"BudgetCounterRecord","used",n(seen,"used"),expectedUsed);addWord(writes,region,at,"BudgetCounterRecord","reserved",n(seen,"reserved"),expectedReserved);
                if(binding.demand().containsKey(actualKey))amounts.put(actualKey,new Amount(held,spent,0,0));
                if(key.metric()==Metric.PROCESS_TREE_LIMIT)processes=expectedUsed;if(key.metric()==Metric.CHILD_COUNT)children=expectedUsed;
            }else{
                // Bootstrap-owned physical heap/thread slots remain in their own baseline until physical retirement.
                long live=Math.addExact(prior.live(),usedDelta),held=Math.subtractExact(n(seen,"reserved"),heldBaseline);
                require(live==0&&held>=0&&held<=prior.held()+prior.live(),"Actual native gauge or live allocation remains unresolved at terminal");if(binding.demand().containsKey(key))amounts.put(key,new Amount(held,0,live,0));else require(held==0,"Unadmitted native gauge reservation remained");
            }
        }
        Region depth=admission.depths().backing();for(var frame:admission.frames()){
            int at=frame.ordinal()*R8NativeSidecars.stride("FrameDepthRecord");RecordImage old=row("FrameDepthRecord",initial,depth,at),seen=row("FrameDepthRecord",actual,depth,at);Worker worker=frame.worker();Amount prior=reserved.receipt().frames().getOrDefault(worker,new Amount(0,0,0,0));long heldBaseline=n(old,"reserved_depth")-prior.held(),held=n(seen,"reserved_depth")-heldBaseline;
            require(n(seen,"current_depth")==n(old,"current_depth")&&n(seen,"unknown_hold")==0&&held>=0&&held<=prior.held(),"Actual native frame lifetime or reservation remains unresolved");if(binding.frameDemand().containsKey(worker))frames.put(worker,new Amount(held,0,0,0));else require(held==0,"Unadmitted native frame reservation remained");
        }
        require(processes>=0&&children>=0&&amounts.keySet().equals(binding.demand().keySet())&&frames.keySet().equals(binding.frameDemand().keySet()),"Actual protected terminal lease population differs");
        RecordImage before=row("LedgerDirectoryPrefix",initial,admission.ledger(),0),after=row("LedgerDirectoryPrefix",actual,admission.ledger(),0);long limit=binding.grant().profile().cap("native_steps");long steps=Math.subtractExact(R8NativeSidecars.gate(before.word("step_gate"),limit).remaining(),R8NativeSidecars.gate(after.word("step_gate"),limit).remaining());require(steps>=0&&steps<=binding.stepAllowance(),"Actual semantic-step charge exceeds admitted lease allowance");
        return new Counters(Map.copyOf(amounts),Map.copyOf(frames),steps,processes,children,List.copyOf(writes));
    }

    @Override public synchronized Receipt observation(LeaseIdentity actual,Ref receipt,String observationId){own(actual);require(!unknown&&observed!=null&&!observedConsumed&&observed.evidence().equals(receipt)&&observed.observationId().equals(observationId),"Actual native Linux terminal receipt unavailable or repeated");observedConsumed=true;return observed;}
    @Override public synchronized Receipt settleKnownUnused(LeaseIdentity actual,String nativeReservation,String settlementId,Ref prior){
        own(actual);require(!unknown&&observedConsumed&&settlement==null&&observed.evidence().equals(prior)&&nativeReservation.equals(observed.nativeReservation()),"Actual Linux terminal managed settlement lineage differs");
        try{
            R8SymbolJson.Checkpoint check=terminalCheck();Map<Region,byte[]> raw=readImages(check);Capture previous=(Capture)captures.get(observed.afterSnapshot());require(sameImages(raw,previous.images()),"Actual terminal ledger changed after terminal observation");
            Map<CounterKey,Amount> counters=new LinkedHashMap<>();Map<Worker,Amount> frames=new LinkedHashMap<>();List<Word> writes=new ArrayList<>();List<CounterKey> ordered=admission.initialCounters().keySet().stream().sorted(Comparator.comparingInt((CounterKey k)->k.metric().code).thenComparingLong(CounterKey::scopeIdentity)).toList();
            for(var entry:observed.counters().entrySet()){CounterKey key=entry.getKey();Amount n=entry.getValue();require(n.live()==0&&n.unknown()==0,"Actual native settlement has live or unknown counter custody");int at=ordered.indexOf(key)*R8NativeSidecars.stride("BudgetCounterRecord");Region region=admission.counters().backing();RecordImage r=row("BudgetCounterRecord",raw,region,at);addWord(writes,region,at,"BudgetCounterRecord","reserved",n(r,"reserved"),Math.subtractExact(n(r,"reserved"),n.held()));counters.put(key,new Amount(0,n.spent(),0,0));}
            for(var entry:observed.frames().entrySet()){Worker worker=entry.getKey();Amount n=entry.getValue();require(n.live()==0&&n.unknown()==0,"Actual native settlement has live or unknown frame custody");int at=admission.frames().stream().filter(f->f.worker().equals(worker)).findFirst().orElseThrow().ordinal()*R8NativeSidecars.stride("FrameDepthRecord");Region region=admission.depths().backing();RecordImage r=row("FrameDepthRecord",raw,region,at);addWord(writes,region,at,"FrameDepthRecord","reserved_depth",n(r,"reserved_depth"),Math.subtractExact(n(r,"reserved_depth"),n.held()));frames.put(worker,new Amount(0,0,0,0));}
            Capture after=capture(mutate(raw,writes,"SETTLE",check),"SETTLE",check);Ref completed=supervisor.retainMetadata("linux-native-ledger-unused-settlement",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_LEDGER_SETTLEMENT","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"actual_actor_history_ref",actorHistory.wire(),"prior_receipt_ref",prior.wire(),"before_snapshot_ref",previous.snapshotRef().wire(),"after_snapshot_ref",after.snapshotRef().wire(),"actual_unused_only",true));
            settlement=receipt(Transition.SETTLE,settlementId,observed,previous.snapshotRef(),after.snapshotRef(),counters,frames,observed.fileEntries(),observed.admittedSteps(),completed,true);return settlement;
        }catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure();throw unavailable("Actual protected Linux unused settlement unresolved: "+failure.getMessage());}
    }
    @Override public synchronized Receipt holdUnknown(LeaseIdentity actual,String nativeReservation,String observationId,Ref prior){own(actual);holdFailure();throw unavailable("Actual Linux unknown custody retained; no unobserved shared-ledger transaction may be synthesized");}
    @Override public synchronized void verifyPhysicalTransaction(LeaseIdentity actual,Binding requested,Receipt receipt){own(actual);require(binding.equals(requested)&&receipt.equals(receipts.get(receipt.evidence())),"Actual Linux native transaction occurrence is foreign or unobserved");supervisor.verifyControllerNativeProof(receipt.evidence());supervisor.verifyControllerNativeProof(receipt.actualStepEvidence());}
    @Override public synchronized NativeCapture capture(LeaseIdentity actual,Ref snapshot){own(actual);NativeCapture result=captures.get(snapshot);require(result!=null,"Actual Linux native snapshot is absent");return result;}
    @Override public synchronized void acceptVerifiedSettlement(LeaseIdentity actual,Receipt receipt)throws R8ExecutionGuard.GuardFailure{
        own(actual);require(!unknown&&!retired,"Actual Linux terminal local backing retirement scope unavailable");R8SymbolJson.Checkpoint check=terminalCheck();
        try{
            if(target==null){require(settlement==null&&reserved!=null&&receipt.priorReceipt().equals(reserved.receipt().evidence())&&receipt.admittedSteps()==0,"Actual unexposed native settlement lineage differs");if(retention!=null)retention.cancelLinuxBeforeTarget();local.runtimeBackings().retireUnexposed(check);if(local.bank()!=null)local.bank().retireUnexposed(check);require(local.mapping().retireUnexposed(check),"Actual unexposed ledger mapping retirement not complete");retired=true;return;}
            require(settlement!=null&&settlement.equals(receipt)&&actorHistory!=null,"Actual Linux terminal managed settlement differs");local.runtimeBackings().retireTerminal(terminalBoundary,actorHistory,check);if(local.bank()!=null)local.bank().retireTerminal(terminalBoundary,actorHistory,check);mapping.retireTerminal(local.heap(),supervisor,terminalBoundary,actorHistory,check);retired=true;local.heap().completeLinuxTerminalRetirement(terminalBoundary,actorHistory,receipt.evidence());}
        catch(RuntimeException|R8ExecutionGuard.GuardFailure failure){holdFailure();throw guardFailure("Actual Linux native mapped backing retirement unresolved",failure);}
    }

    private Receipt receipt(Transition transition,String observation,Receipt prior,Ref before,Ref after,Map<CounterKey,Amount> counters,Map<Worker,Amount> frames,Map<String,Long> files,long steps,Ref completion,boolean unused){
        Ref step=supervisor.retainMetadata("linux-native-protected-step-receipt",Json.obj("schema","AIC.ProtectedNativeStepReceipt/1","lease",lease.wire(),"runtime_identity",runtimeWire(),"observation_id",observation,"native_reservation",prior.nativeReservation(),"transition",transition.name(),"before_snapshot_ref",before.wire(),"after_snapshot_ref",after.wire(),"admitted_steps",Long.toString(steps),"actual_transaction_completion_ref",completion.wire(),"actual_outcome_terminal_ref",outcomeDrain==null?null:outcomeDrain.terminalEvidence().wire()));
        Map<String,Object> count=new LinkedHashMap<>(),depth=new LinkedHashMap<>(),file=new LinkedHashMap<>();counters.forEach((k,v)->count.put(k.metric().field+"/"+k.scopeIdentity(),amount(v)));frames.forEach((k,v)->depth.put(k.id()+"/"+k.generation(),amount(v)));files.forEach((k,v)->file.put(k,Long.toString(v)));
        Ref evidence=supervisor.retainMetadata("linux-native-protected-managed-receipt",Json.obj("schema","AIC.ProtectedNativeManagedReceipt/1","lease",lease.wire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"runtime_identity",runtimeWire(),"transition",transition.name(),"observation_id",observation,"native_reservation",prior.nativeReservation(),"prior_receipt_ref",prior.evidence().wire(),"before_snapshot_ref",before.wire(),"after_snapshot_ref",after.wire(),"lease_counters",count,"lease_frames",depth,"file_entries",file,"admitted_steps",Long.toString(steps),"actual_step_evidence_ref",step.wire(),"unused_proved",unused));Receipt receipt=new Receipt(evidence,transition,observation,prior.nativeReservation(),prior.evidence(),before,after,counters,frames,files,steps,step,unused);receipts.put(evidence,receipt);return receipt;
    }
    private Map<String,Object> runtimeWire(){var r=binding.runtime();return Json.obj("runtime_instance",Long.toString(r.runtimeInstance()),"run_ledger_identity",Long.toString(r.ledgerId()),"ledger_generation",Long.toString(r.generation()),"authority_id",Long.toString(r.authorityId()));}
    private static Map<String,Object> amount(Amount a){return Json.obj("held",Long.toString(a.held()),"spent",Long.toString(a.spent()),"live",Long.toString(a.live()),"unknown",Long.toString(a.unknown()));}
    private Map<String,Long> cumulative(Map<CounterKey,Amount> amounts){Map<String,Long> result=new LinkedHashMap<>();amounts.forEach((k,v)->{if(k.metric().cumulative)result.merge(k.metric().field,v.spent(),Math::max);});return Map.copyOf(result);}
    private Map<String,Long> managedFiles(Map<String,Long> files){if(!binding.demand().containsKey(key(Metric.TOTAL_FILE_COUNT)))return Map.of();require(files.keySet().equals(fileAllowances.stream().map(R8EffectBroker.FileAllowance::slotId).collect(java.util.stream.Collectors.toSet())),"Actual rooted file population differs");return Map.copyOf(files);}
    private CounterKey key(Metric metric){return new CounterKey(metric,binding.runtime().ledgerId());}
    private void own(LeaseIdentity actual){require(lease.equals(actual),"Foreign Linux managed lease");}
    private void holdFailure(){unknown=true;try{local.mapping().holdReservationUnknown();}catch(RuntimeException|R8ExecutionGuard.GuardFailure ignored){}local.runtimeBackings().hold();if(local.bank()!=null)local.bank().holdTerminalUnknown();if(retention!=null)try{retention.holdUnknown();}catch(RuntimeException ignored){}}
    private static R8SymbolJson.Checkpoint terminalCheck(){long deadline=System.nanoTime()+5_000_000_000L;return ()->require(System.nanoTime()-deadline<0,"Actual Linux terminal custody observation deadline exceeded");}
    private static R8ExecutionGuard.GuardFailure guardFailure(String message,Throwable failure){var result=new R8ExecutionGuard.GuardFailure("E_ENFORCEMENT_UNAVAILABLE",message,true);result.addSuppressed(failure);return result;}
    private static AicException unavailable(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private static void require(boolean valid,String message){if(!valid)throw unavailable(message);}
    private static boolean zero(byte[] bytes){for(byte b:bytes)if(b!=0)return false;return true;}
    private static boolean sameCounts(Object a,Map<String,Long> b){Map<String,Long> values=new LinkedHashMap<>();Json.object(a).forEach((k,v)->values.put(k,v instanceof Number n?n.longValue():R8Budget.unsigned(v)));return values.equals(b);}
    private static long n(RecordImage row,String name){return row.word(name).longValueExact();}
    private static RecordImage row(String kind,Map<Region,byte[]> bytes,Region region,int offset){return R8NativeSidecars.decode(kind,bytes.get(region),offset);}
    private static byte[] word(long value){return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();}
    private static void addWord(List<Word> writes,Region region,int at,String record,String field,long before,long after){require(after>=0,"Actual terminal ledger count underflow");if(before!=after)writes.add(new Word(new Span(region,Math.addExact(at,R8NativeSidecars.fieldOffset(record,field)),8),before,after));}

    private List<Region> regions(){List<Region> result=new ArrayList<>();result.add(admission.ledger());for(TableGrant table:List.of(admission.counters(),admission.depths(),admission.denials())){result.add(table.descriptor());if(table.backing()!=null)result.add(table.backing());}return List.copyOf(result);}
    private Map<Region,byte[]> images(NativeCapture captured){Map<Region,byte[]> result=new LinkedHashMap<>();for(Region region:regions())result.put(region,captured.read(region.address(),Math.toIntExact(region.bytes()),BigInteger.valueOf(region.charge())));return result;}
    private Map<Region,byte[]> readImages(R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{Map<Region,byte[]> result=new LinkedHashMap<>();for(Region region:regions()){byte[] data=new byte[Math.toIntExact(region.bytes())];for(int offset=0;offset<data.length;){check.check();int count=Math.min(8192,data.length-offset);byte[] block=mapping.terminalRead(local.heap(),supervisor,terminalBoundary,region,offset,count,check);System.arraycopy(block,0,data,offset,count);offset+=count;}result.put(region,data);}return result;}
    private static boolean sameImages(Map<Region,byte[]> left,Map<Region,byte[]> right){return left.keySet().equals(right.keySet())&&left.entrySet().stream().allMatch(e->Arrays.equals(e.getValue(),right.get(e.getKey())));}
    private Map<Region,byte[]> mutate(Map<Region,byte[]> before,List<Word> writes,String phase,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{
        require(sameImages(before,readImages(check)),"Actual terminal ledger changed before controller transaction");if(writes.isEmpty())return before;
        Map<Region,byte[]> expected=new LinkedHashMap<>();before.forEach((region,data)->expected.put(region,data.clone()));for(Word write:writes){int at=Math.toIntExact(write.span().offset());byte[] region=expected.get(write.span().region());require(ByteBuffer.wrap(region).order(ByteOrder.LITTLE_ENDIAN).getLong(at)==write.before(),"Actual terminal transaction prior word differs");System.arraycopy(word(write.after()),0,region,at,8);}
        Ref evidence=supervisor.retainMetadata("linux-terminal-ledger-transaction",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_LEDGER_TRANSACTION","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"allocation_ref",admission.ledger().allocation().receipt().wire(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"phase",phase,"fields",writes.stream().map(w->Json.obj("address",w.span().region().address().toString(),"offset",Long.toString(w.span().offset()),"before",Long.toString(w.before()),"after",Long.toString(w.after()))).toList()));
        var transaction=new R8NativeBootstrapHeap.LocalLedgerTransaction(R8NativeBootstrapHeap.LocalTransactionKind.SETTLE,admission.ledger().allocation(),regions(),writes.stream().map(Word::span).toList(),evidence);
        var result=mapping.terminalMutation(local.heap(),supervisor,terminalBoundary,transaction,access->{for(Word write:writes){require(Arrays.equals(access.read(write.span().region(),write.span().offset(),8),word(write.before())),"Actual terminal field changed before write");access.write(write.span(),word(write.after()));}access.fence();return Boolean.TRUE;},check);
        Map<Region,byte[]> after=readImages(check);require(sameImages(after,expected),"Actual post-terminal ledger changed outside exact admitted fields");supervisor.retainMetadata("linux-terminal-ledger-mutation-readback",Json.obj("kind","ACTUAL_LINUX_TERMINAL_LEDGER_MUTATION_READBACK","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"transaction_ref",evidence.wire(),"actual_full_backing_sha256",result.actualFullBackingSha256(),"actual_all_ledger_fields_readback",true));return after;
    }
    private void verifyImmutableGeometry(Map<Region,byte[]> before,Map<Region,byte[]> after){
        for(TableGrant table:List.of(admission.counters(),admission.depths(),admission.denials()))require(Arrays.equals(before.get(table.descriptor()),after.get(table.descriptor())),"Actual native ledger descriptor geometry or lock changed");
        RecordImage root0=row("LedgerDirectoryPrefix",before,admission.ledger(),0),root1=row("LedgerDirectoryPrefix",after,admission.ledger(),0);for(var f:root0.values().keySet())if(!Set.of("step_gate","next_identity").contains(f))require(root0.word(f).equals(root1.word(f)),"Actual native ledger immutable header changed: "+f);require(root1.word("next_identity").compareTo(root0.word("next_identity"))>=0&&root1.word("ledger_lock").signum()==0,"Actual locked or regressed terminal native ledger");
        Region counters=admission.counters().backing();for(int i=0;i<admission.counters().capacity();i++){RecordImage a=row("BudgetCounterRecord",before,counters,i*72),b=row("BudgetCounterRecord",after,counters,i*72);for(var f:a.values().keySet())if(!Set.of("used","reserved","unknown_hold").contains(f))require(a.word(f).equals(b.word(f)),"Actual native counter identity changed");}
        Region depth=admission.depths().backing();for(var frame:admission.frames()){RecordImage a=row("FrameDepthRecord",before,depth,frame.ordinal()*48),b=row("FrameDepthRecord",after,depth,frame.ordinal()*48);for(String f:List.of("worker_id","worker_generation","limit"))require(a.word(f).equals(b.word(f)),"Actual native worker identity changed");}
        if(depth!=null)for(int i=admission.frames().size();i<admission.depths().capacity();i++)require(Arrays.equals(Arrays.copyOfRange(before.get(depth),i*48,(i+1)*48),Arrays.copyOfRange(after.get(depth),i*48,(i+1)*48)),"Unexpected actual native worker depth publication");
        Region denial=admission.denials().backing();for(int i=0;i<admission.denials().capacity();i++){int at=i*R8NativeSidecars.stride("DenialCellRecord");require(R8NativeReceiptRetention.read(before.get(denial),at).equals(R8NativeReceiptRetention.read(after.get(denial),at)),"Actual native denial slot identity changed");}
    }
    private Capture capture(Map<Region,byte[]> bytes,String phase,R8SymbolJson.Checkpoint check)throws R8ExecutionGuard.GuardFailure{require(sameImages(bytes,readImages(check)),"Actual terminal ledger capture is not coherent");Capture captured=new Capture(bytes,phase);captures.put(captured.snapshotRef(),captured);return captured;}

    private final class Capture implements NativeCapture {
        private final Map<Region,Ref> retained=new LinkedHashMap<>();private final Ref reference,proof;
        Capture(Map<Region,byte[]> bytes,String phase){
            for(var item:bytes.entrySet())retained.put(item.getKey(),supervisor.retainNativeWitnessBytes("linux-native-terminal-ledger-bytes","application/octet-stream",item.getValue()));List<Map<String,Object>> tables=new ArrayList<>();for(String pointer:List.of("counter_table","depth_table","denial_cells")){TableGrant table=table(pointer);String kind=switch(pointer){case "counter_table"->"BudgetCounterRecord";case "depth_table"->"FrameDepthRecord";default->"DenialCellRecord";};Ref backing=table.backing()==null?supervisor.retainNativeWitnessBytes("linux-native-terminal-empty","application/octet-stream",new byte[0]):retained.get(table.backing());tables.add(Json.obj("pointer_field",pointer,"record_kind",kind,"descriptor_address",table.descriptor().address().toString(),"descriptor_charge",Long.toString(table.descriptor().charge()),"descriptor_ref",retained.get(table.descriptor()).wire(),"backing_ref",backing.wire()));}
            proof=supervisor.retainMetadata("linux-native-terminal-ledger-capture-boundary",Json.obj("kind","ACTUAL_LINUX_NATIVE_TERMINAL_LEDGER_CAPTURE","identity",binding.plan().identity(),"lease_id",lease.leaseId(),"actual_terminal_boundary_ref",terminalBoundary.wire(),"phase",phase,"actual_exclusive_quiescent_readback",true));reference=supervisor.retainMetadata("linux-native-terminal-ledger-snapshot",Json.obj("schema","AIC.ProtectedNativeManagedSnapshot/1","lease",lease.wire(),"runtime_identity",runtimeWire(),"actual_controller_admission_ref",binding.actualControllerAdmission().wire(),"ledger_address",admission.ledger().address().toString(),"ledger_charge",Long.toString(admission.ledger().charge()),"ledger_bytes_ref",retained.get(admission.ledger()).wire(),"tables",tables,"actual_capture_boundary_ref",proof.wire()));
        }
        private TableGrant table(String pointer){return switch(pointer){case "counter_table"->admission.counters();case "depth_table"->admission.depths();case "denial_cells"->admission.denials();default->throw unavailable("Unknown actual terminal ledger table");};}
        Map<Region,byte[]> images(){Map<Region,byte[]> result=new LinkedHashMap<>();retained.forEach((r,ref)->result.put(r,supervisor.readNativeAdmissionBytes(ref)));return result;}
        @Override public Ref snapshotRef(){return reference;}
        @Override public void verifyCaptured(LeaseIdentity actual,Ref controllerAdmission){own(actual);require(binding.actualControllerAdmission().equals(controllerAdmission),"Actual terminal snapshot admission differs");supervisor.verifyControllerNativeProof(reference);supervisor.verifyControllerNativeProof(proof);supervisor.verifyControllerNativeProof(terminalBoundary);}
        private Region region(BigInteger address,BigInteger extent,BigInteger charge){return retained.keySet().stream().filter(r->r.address().equals(address)&&BigInteger.valueOf(r.bytes()).equals(extent)&&BigInteger.valueOf(r.charge()).equals(charge)).findFirst().orElseThrow(()->unavailable("Actual terminal ledger extent is outside observed backing"));}
        @Override public byte[] read(BigInteger address,int bytes,BigInteger charge){return supervisor.readNativeAdmissionBytes(retained.get(region(address,BigInteger.valueOf(bytes),charge)));}
        @Override public void identity(RecordImage image,R8NativeSidecars.Field field,BigInteger id){
            if(!image.geometry().id().equals("DenialCellRecord")){local.ledger().controller().identity(image,field,id);return;}
            long value=id.longValueExact();boolean known=switch(field.name()){case "slot_id"->admission.denialSlots().stream().anyMatch(s->s.id()==value);case "owner_actor"->tables.runtime().admission().activeActors().stream().anyMatch(a->a.actor()==value&&image.word("actor_generation").longValueExact()==a.generation());case "actor_generation"->tables.runtime().admission().activeActors().stream().anyMatch(a->a.generation()==value&&image.word("owner_actor").longValueExact()==a.actor());case "diagnostic_code"->catalogContains("diagnostics",value);default->false;};require(known,"Actual denial cell identity outside admitted native catalog");
        }
        @Override public void reference(RecordImage image,R8NativeSidecars.Field field,String domain,BigInteger id){require(image.geometry().id().equals("DenialCellRecord")&&field.name().equals("semantic_site")&&catalogContains("sites",id.longValueExact()),"Actual terminal denial semantic occurrence outside retained catalog");}
        private boolean catalogContains(String population,long id){return Json.array(supervisor.readNativeAdmissionContent(local.startupSources().catalog()).get(population)).stream().map(Json::object).anyMatch(r->R8Budget.unsigned(r.get("numeric_id"))==id);}
        @Override public void pointer(RecordImage image,R8NativeSidecars.Field field,BigInteger address){local.ledger().controller().pointer(image,field,address);}
        @Override public void protectedExtent(BigInteger address,BigInteger extent,int alignment,BigInteger charge){region(address,extent,charge);local.ledger().controller().protectedExtent(address,extent,alignment,charge);}
        @Override public void processIdentity(BigInteger runtime,BigInteger generation,BigInteger scope){throw unavailable("Unexpected process identity in actual terminal ledger capture");}
        @Override public void commonLedger(BigInteger runtime,BigInteger ledger,BigInteger generation,BigInteger authority){local.ledger().controller().commonLedger(runtime,ledger,generation,authority);}
        @Override public R8NativeSidecars.ObservedRecord ledgerDescriptor(RecordImage ledger,BigInteger address,String field){TableGrant t=table(field);require(t.descriptor().address().equals(address),"Actual terminal ledger descriptor address differs");return new R8NativeSidecars.ObservedRecord(supervisor.readNativeAdmissionBytes(retained.get(t.descriptor())),BigInteger.valueOf(t.descriptor().charge()));}
    }
}
