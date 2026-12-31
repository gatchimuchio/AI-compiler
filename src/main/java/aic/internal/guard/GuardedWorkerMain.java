package aic.internal.guard;

/** Fixed private same-JAR guarded compiler entrypoint. */
public final class GuardedWorkerMain {
    private GuardedWorkerMain(){}
    public static void main(String[] args){System.exit(aic.R8GuardedCompilationWorker.runPrivate(args));}
}
