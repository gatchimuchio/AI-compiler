package aic;

import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Map;
import java.util.function.Supplier;

/** Public Java entry points for the AIC compiler and its result protocol. */
public final class AICompiler {
    private AICompiler() {}

    public record Invocation(Map<String, Object> response, int exitCode) {
        public String json() {
            return Json.stringify(response);
        }
    }

    public static void compile(byte[] source, String target, Path output) {
        Native.compile(source, target, output);
    }

    /** R8 direct compilation through the exact scoped supervisor and guarded worker. */
    public static CompileResult compile(CompileRequest request) {
        return R8DirectCompileController.compile(request);
    }

    public static Invocation run(Path request, Path resultDirectory) {
        return invoke("RUN", () -> Runner.run(request, resultDirectory));
    }

    /** Ordinary R8 raw or confirmed request under the actual scoped guard. */
    public static RunResult run(RunRequest request) {
        return R8RunController.run(request);
    }

    public static Invocation inspect(Path result) {
        return invoke("INSPECT", () -> Runner.inspect(result));
    }

    public static Invocation verify(Path result, Path executionProfile) {
        return invoke("VERIFY", () -> Saved.verify(result, executionProfile));
    }

    static Invocation usage(String command, String message) {
        return from(Runner.failure(command, new RunState.Failure("REQUEST_CHECK", "REJECTED",
                "E_USAGE", "INVALID", message)));
    }

    private static Invocation invoke(String command, Supplier<Runner.Outcome> call) {
        try {
            return from(call.get());
        } catch (RunState.Failure failure) {
            return from(Runner.failure(command, failure));
        } catch (AicException e) {
            var failure = command.equals("INSPECT") && !e.code.equals("E_ARTIFACT_MISSING")
                    ? new RunState.Failure("RESULT_COMMIT", "FAIL", e.code, "OUTPUT", e.getMessage())
                    : RunState.from(command.equals("INSPECT") ? "RESULT_COMMIT" : "REQUEST_CHECK", e);
            return from(Runner.failure(command, failure));
        } catch (InvalidPathException e) {
            return usage(command, "invalid path");
        }
    }

    private static Invocation from(Runner.Outcome outcome) {
        return new Invocation(outcome.response(), outcome.exitCode());
    }
}
