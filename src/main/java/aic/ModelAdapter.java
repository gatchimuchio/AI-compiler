package aic;

import java.nio.file.Path;
import java.util.List;

/** Package-private seam shared by the running product and isolated observations. */
interface ModelAdapter {
    enum Origin { REAL_REMOTE, FIXTURE, REPLAY }

    default Origin origin() { return Origin.FIXTURE; }
    default String id() { return "fixture"; }

    // A local count may be checked here. Report its budget failure without starting an attempt.
    default void validate(OpenAi.Config config, List<OpenAi.Message> messages) {}

    // Preparation can fail without beginning a logical attempt. It must not send anything.
    Prepared prepare(OpenAi.Config config, List<OpenAi.Message> messages, Path localEnvRoot);

    @FunctionalInterface
    interface Prepared {
        OpenAi.Generation generate(ModelBudget.Attempt budget, long remainingMs);
    }
}
