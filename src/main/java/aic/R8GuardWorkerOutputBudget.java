package aic;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Common-budget custody for the actual worker application output and diagnostic files. */
final class R8GuardWorkerOutputBudget {
    private final R8Budget budget;
    private final R8Policy.Grant grant;
    private final Path stdout,stderr;
    private final long stdoutLimit,stderrLimit;
    private final R8Budget.Reservation bytes;
    private final R8Budget.FileReservation stdoutEntry,stderrEntry;
    private boolean armEntered,settled;

    R8GuardWorkerOutputBudget(R8ExecutionGuard.Spec spec,R8Policy.Grant grant,R8Budget budget){
        this.budget=budget;this.grant=grant;stdout=spec.stdout();stderr=spec.stderr();
        if(stdout.equals(stderr)||budget.profile()!=grant.profile())throw blocked("Worker stream admission identity differs");
        stdoutLimit=Math.min(spec.outputLimit(),budget.profile().cap("stdout_bytes"));
        stderrLimit=spec.outputLimit(); // Host guard supplies the actual diagnostic stream ceiling.
        if(stderrLimit>budget.profile().cap("stderr_bytes"))throw blocked("Actual worker diagnostic bound exceeds the granted stderr cap");
        checkAbsent(stdout);checkAbsent(stderr);
        long all=Math.addExact(stdoutLimit,stderrLimit);
        bytes=budget.reserve(Map.of("stdout_bytes",stdoutLimit,"stderr_bytes",stderrLimit,
                "filesystem_write_bytes",all,"io_bytes",all),BigDecimal.ZERO);
        R8Budget.FileReservation first=null,second=null;
        try{
            first=budget.reserveFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,stdout,false),1);
            second=budget.reserveFileEntries(grant.coveringRootIdentities(R8Policy.RootAccess.CREATE_PRIVATE,stderr,false),1);
        }catch(RuntimeException failure){
            if(first!=null)budget.settleFileEntries(first,R8Budget.Settlement.PROVEN_UNSENT);
            budget.settle(bytes,R8Budget.Settlement.PROVEN_UNSENT,BigDecimal.ZERO);throw failure;
        }
        stdoutEntry=first;stderrEntry=second;
    }
    private static AicException blocked(String message){return new AicException("E_ENFORCEMENT_UNAVAILABLE",message);}
    private void checkAbsent(Path path){
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,false);
        if(!Files.notExists(path,LinkOption.NOFOLLOW_LINKS))throw blocked("Worker output path must be independently absent before admission");
    }
    Map<String,Object> reservationReadback(){return Json.obj("kind","ACTUAL_GUARDED_WORKER_STREAM_RESERVATION",
            "stdout_path",stdout.toString(),"stderr_path",stderr.toString(),"stdout_maximum_bytes",Long.toString(stdoutLimit),
            "stderr_maximum_bytes",Long.toString(stderrLimit),"common_budget",budget.snapshot());}
    synchronized void beforeArm(){
        if(armEntered||settled)throw blocked("Worker output reservation already entered");
        checkAbsent(stdout);checkAbsent(stderr);armEntered=true;
    }
    synchronized void armFailed(){if(!settled)unknown("Worker arm outcome did not establish final output custody");}
    private Map<String,Object> observe(Path path){
        grant.requireRoot(R8Policy.RootAccess.CREATE_PRIVATE,path,true);
        String identity=R8Policy.stableFileIdentity(path);
        try{
            long size=Files.size(path);
            if(!identity.equals(R8Policy.stableFileIdentity(path))||size!=Files.size(path))throw blocked("Actual terminal output identity or extent changed");
            return Json.obj("path",path.toString(),"identity",identity,"size_bytes",Long.toString(size));
        }catch(java.io.IOException e){throw blocked("Actual terminal output extent unavailable");}
    }
    synchronized Map<String,Object> settle(R8ExecutionGuard.Outcome outcome){
        if(settled||!armEntered)throw blocked("Actual worker stream reservation terminal state unavailable");
        if(outcome.stop()==null||!outcome.stop().complete()||!outcome.stop().quiescent())
            return unknown("Actual stream writers are not independently quiescent");
        Map<String,Object> out,err;
        try{out=observe(stdout);err=observe(stderr);}catch(RuntimeException failure){return unknown("Actual output file custody incomplete");}
        long a=R8Budget.unsigned(out.get("size_bytes")),b=R8Budget.unsigned(err.get("size_bytes"));
        Map<String,Long> counters=new LinkedHashMap<>();counters.put("stdout_bytes",a);counters.put("stderr_bytes",b);
        counters.put("filesystem_write_bytes",Math.addExact(a,b));counters.put("io_bytes",Math.addExact(a,b));
        boolean violation=false;
        for(var counter:counters.entrySet())try{budget.observeConsumption(bytes,counter.getKey(),counter.getValue());}
        catch(AicException e){if(!"E_LIMIT".equals(e.code()))throw e;violation=true;}
        budget.consumeFileEntries(stdoutEntry,1);budget.consumeFileEntries(stderrEntry,1);
        budget.settleFileEntries(stdoutEntry,R8Budget.Settlement.KNOWN_COMPLETE);
        budget.settleFileEntries(stderrEntry,R8Budget.Settlement.KNOWN_COMPLETE);
        budget.settle(bytes,R8Budget.Settlement.KNOWN_COMPLETE,BigDecimal.ZERO);settled=true;
        return Json.obj("kind","ACTUAL_GUARDED_WORKER_STREAM_SETTLEMENT","state",violation?"LIMIT_EXCEEDED":"KNOWN_COMPLETE",
                "stdout",out,"stderr",err,"counters",counters,"common_budget",budget.snapshot());
    }
    private Map<String,Object> unknown(String reason){
        budget.settle(bytes,R8Budget.Settlement.UNKNOWN,null);
        budget.settleFileEntries(stdoutEntry,R8Budget.Settlement.UNKNOWN);
        budget.settleFileEntries(stderrEntry,R8Budget.Settlement.UNKNOWN);settled=true;
        return Json.obj("kind","ACTUAL_GUARDED_WORKER_STREAM_SETTLEMENT","state","UNKNOWN","reason",reason,"common_budget",budget.snapshot());
    }
}
