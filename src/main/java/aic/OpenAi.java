package aic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Bounded OpenAI Responses transport with a separate token-count preflight. */
final class OpenAi implements ModelAdapter {
    static final OpenAi INSTANCE = new OpenAi();
    private static final URI ENDPOINT = URI.create("https://api.openai.com/v1/responses");
    private static final URI TOKEN_COUNT = URI.create("https://api.openai.com/v1/responses/input_tokens");
    private static final String ENV = "OPENAI_API_KEY";
    private static final int MAX_ENV_BYTES = 65_536;
    private static final int MAX_BODY_BYTES = Integer.MAX_VALUE - 8;
    private static final ProxySelector DIRECT = new ProxySelector() {
        @Override public List<Proxy> select(URI uri) { return List.of(Proxy.NO_PROXY); }
        @Override public void connectFailed(URI uri, SocketAddress address, IOException failure) {}
    };

    record Config(String endpoint, String modelId, String credentialRef, long timeoutMs,
            long maxInputTokens, long maxOutputTokens, long maxResponseBytes,
            boolean structuredRelations, List<Sampling> sampling) {}
    record Message(String role, String content) {}
    record Sampling(String name, Object value, boolean applicable) {}
    record Generation(String providerId, String modelId, String modelRevision, String requestId,
            String httpRequestId, String startedAt, String endedAt, String status, String candidateContent,
            String usageInputTokens, String usageOutputTokens, Long preflightInputTokens,
            String finishReason, int httpStatus, byte[] rawResponse) {}

    enum Kind { BLOCKED, REJECTED, UNSUPPORTED, LIMIT, TIMEOUT, FAILED, INTERRUPTED_UNKNOWN }

    static final class Failure extends RuntimeException {
        final Kind kind;
        final String code;
        final byte[] rawResponse;

        Failure(Kind kind, String code, String message, byte[] rawResponse) {
            super(message);
            this.kind = kind;
            this.code = code;
            this.rawResponse = rawResponse;
        }

        Kind kind() { return kind; }
        String code() { return code; }
        byte[] rawResponse() { return rawResponse; }
    }

    private OpenAi() {}

    @Override public Origin origin() { return Origin.REAL_REMOTE; }
    @Override public String id() { return "openai-responses"; }

    @Override public void validate(Config config, List<Message> messages) {
        validateConfig(config, messages);
    }

    static String timestampNow() { return Instant.now().toString(); }

    static void validateConfig(Config config, List<Message> messages) {
        if (config.modelId() == null || config.modelId().isEmpty() || config.modelId().length() > 128
                || !config.modelId().chars().allMatch(ch -> ch < 128)) {
            throw fail(Kind.REJECTED, "E_MODEL_ID", "model_id must be an ASCII identifier of 1–128 bytes");
        }
        if (config.timeoutMs() <= 0 || config.maxInputTokens() <= 0 || config.maxOutputTokens() < 16
                || config.maxResponseBytes() <= 0 || config.maxResponseBytes() > MAX_BODY_BYTES) {
            throw fail(Kind.REJECTED, "E_MODEL_LIMIT", "invalid timeout, token or response byte budget");
        }
        if (messages == null || messages.isEmpty()) {
            throw fail(Kind.REJECTED, "E_PROMPT_EMPTY", "at least one prompt message is required");
        }
        for (Message message : messages) {
            if (message == null || message.role() == null || message.content() == null
                    || !Set.of("system", "developer", "user").contains(message.role())) {
                throw fail(Kind.UNSUPPORTED, "E_PROMPT_ROLE", "only system, developer and user messages are supported");
            }
        }
        checkEndpoint(config.endpoint());
        if (!ENV.equals(config.credentialRef())) {
            throw fail(Kind.REJECTED, "E_CREDENTIAL_REF", "only the OPENAI_API_KEY credential reference is accepted");
        }
        validateSampling(config.sampling());
    }

    @Override public Prepared prepare(Config config, List<Message> messages, Path localEnvRoot) {
        validateConfig(config, messages);
        String credential = credential(localEnvRoot);
        var body = requestBody(config, messages);
        if (hasSecret(body, credential)) {
            throw fail(Kind.REJECTED, "E_PROMPT_SECRET", "prompt or model settings contain the configured credential");
        }
        HttpClient client;
        try {
            client = HttpClient.newBuilder().connectTimeout(Duration.ofMillis(config.timeoutMs()))
                    .followRedirects(HttpClient.Redirect.NEVER).proxy(DIRECT)
                    .version(HttpClient.Version.HTTP_1_1).build();
        } catch (RuntimeException e) {
            throw fail(Kind.FAILED, "E_API_CLIENT", "could not construct the HTTPS client");
        }
        return (budget, remainingMs) -> generate(config, body, credential, client, budget, remainingMs);
    }

    private static Generation generate(Config config, Map<String, Object> body, String credential,
            HttpClient client, ModelBudget.Attempt budget, long remainingMs) {
        String startedAt = timestampNow();
        long started = System.nanoTime();
        long limit = Math.min(config.timeoutMs(), remainingMs);
        long count = countInput(client, credential, config, body, started, limit, budget.tokenCount());
        var response = exchange(client, ENDPOINT, credential, Json.bytes(body),
                remaining(limit, started), (int) config.maxResponseBytes(), budget.generation());
        byte[] raw = response.body();
        rejectSecret(raw, credential);
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw httpFailure(status, raw);
        }

        Map<String, Object> result;
        try {
            result = Json.object(Json.parse(raw));
        } catch (AicException e) {
            result = Map.of();
        }
        if (hasSecret(result, credential)) throw secretResponse();
        String providerStatus = string(result.get("status"));
        if (providerStatus == null || !Set.of("completed", "queued", "in_progress", "unknown",
                "incomplete", "failed", "cancelled").contains(providerStatus)) {
            providerStatus = "invalid_envelope";
        }
        var usage = objectOrEmpty(result.get("usage"));
        String reportedModel = string(result.get("model"));
        String reason = string(objectOrEmpty(result.get("incomplete_details")).get("reason"));
        String requestId = budget.generation().requestId();
        String candidate = providerStatus.equals("completed") ? extractOutput(result) : null;
        if (candidate != null && candidate.contains(credential)) throw secretResponse();
        return new Generation("openai", reportedModel == null ? config.modelId() : reportedModel,
                null, string(result.get("id")), requestId, startedAt, timestampNow(), providerStatus,
                candidate,
                decimalToken(usage.get("input_tokens")), decimalToken(usage.get("output_tokens")),
                count, reason == null ? providerStatus : reason, status, raw);
    }

    private static long countInput(HttpClient client, String credential, Config config,
            Map<String, Object> generation, long started, long limit, ModelBudget.Call observation) {
        var countRequest = Json.obj("model", generation.get("model"), "input", generation.get("input"));
        for (String option : List.of("text", "reasoning")) {
            if (generation.containsKey(option)) countRequest.put(option, generation.get(option));
        }
        var response = exchange(client, TOKEN_COUNT, credential, Json.bytes(countRequest),
                remaining(limit, started), (int) Math.min(config.maxResponseBytes(), 65_536), observation);
        int status = response.statusCode();
        rejectSecret(response.body(), credential);
        if (status != 200) {
            throw httpFailure(status, response.body());
        }
        Long count = null;
        try {
            var decoded = Json.object(Json.parse(response.body()));
            if ("response.input_tokens".equals(decoded.get("object"))) {
                count = tokenCount(decoded.get("input_tokens"));
            }
        } catch (AicException e) {
            // Token counting is a precondition, so malformed output prevents generation.
        }
        if (count == null) {
            throw fail(Kind.FAILED, "E_TOKEN_COUNT_FORMAT", "provider did not report a valid input token count", response.body());
        }
        observation.recordInputTokens(count);
        if (count > config.maxInputTokens()) {
            throw fail(Kind.LIMIT, "E_RESOURCE_LIMIT", "input tokens exceed the declared MODEL budget", response.body());
        }
        return count;
    }

    private static long remaining(long limit, long started) {
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        if (elapsed >= limit) {
            throw fail(Kind.TIMEOUT, "E_DEADLINE", "the MODEL deadline expired before sending");
        }
        return limit - elapsed;
    }

    private static void checkEndpoint(String endpoint) {
        try {
            var uri = URI.create(endpoint);
            if ("https".equals(uri.getScheme()) && "api.openai.com".equals(uri.getHost())
                    && uri.getPort() == -1 && uri.getRawUserInfo() == null && uri.getRawQuery() == null
                    && uri.getRawFragment() == null
                    && Set.of("/v1", "/v1/", "/v1/responses").contains(uri.getRawPath())) return;
        } catch (IllegalArgumentException | NullPointerException e) {
            // A rejected local endpoint never receives credentials.
        }
        throw fail(Kind.REJECTED, "E_API_ENDPOINT", "only the official OpenAI HTTPS Responses endpoint is accepted");
    }

    private static Map<String, Object> requestBody(Config config, List<Message> messages) {
        var input = messages.stream().map(message -> Json.obj(
                "role", message.role(), "content", message.content())).toList();
        var body = Json.obj("model", config.modelId(), "input", input,
                "max_output_tokens", config.maxOutputTokens(), "store", false);
        if (config.structuredRelations()) {
            var string = Json.obj("type", "string");
            var relation = Json.obj("type", "object", "additionalProperties", false,
                    "required", List.of("clause_id", "symbol_ids", "relation_status", "evidence"),
                    "properties", Json.obj("clause_id", string,
                            "symbol_ids", Json.obj("type", "array", "items", string),
                            "relation_status", Json.obj("type", "string", "enum",
                                    List.of("REPRESENTED", "CONTRADICTED", "UNREPRESENTED",
                                            "UNKNOWN", "NOT_APPLICABLE")),
                            "evidence", string));
            var schema = Json.obj("type", "object", "additionalProperties", false,
                    "required", List.of("source", "relations"), "properties",
                    Json.obj("source", string, "relations", Json.obj("type", "array", "items", relation)));
            body.put("text", Json.obj("format", Json.obj("type", "json_schema",
                    "name", "aic_source_and_relations", "strict", true, "schema", schema)));
        }
        for (var setting : config.sampling()) {
            if (!setting.applicable()) continue;
            if (setting.name().equals("reasoning.effort")) {
                body.put("reasoning", Json.obj("effort", setting.value()));
            } else body.put(setting.name(), setting.value());
        }
        return body;
    }

    private static void validateSampling(List<Sampling> settings) {
        var seen = new HashSet<String>();
        if (settings == null) {
            throw fail(Kind.REJECTED, "E_SAMPLING_TYPE", "a sampling record is required");
        }
        for (var setting : settings) {
            if (setting == null || setting.name() == null || setting.name().isEmpty()) {
                throw fail(Kind.REJECTED, "E_SAMPLING_TYPE", "sampling parameter name is invalid");
            }
            if (!seen.add(setting.name())) {
                throw fail(Kind.REJECTED, "E_SAMPLING_DUPLICATE", "sampling parameter names must be unique");
            }
            if (!setting.applicable()) continue;
            boolean valid = switch (setting.name()) {
                case "temperature" -> numericRange(setting.value(), 2);
                case "top_p" -> numericRange(setting.value(), 1);
                case "reasoning.effort" -> setting.value() instanceof String effort
                        && Set.of("none", "minimal", "low", "medium", "high", "xhigh", "max").contains(effort);
                default -> throw fail(Kind.UNSUPPORTED, "E_SAMPLING_UNSUPPORTED", "unsupported OpenAI sampling parameter");
            };
            if (!valid) {
                throw fail(Kind.REJECTED, "E_SAMPLING_TYPE", "OpenAI sampling value is outside its declared range");
            }
        }
    }

    private static boolean numericRange(Object value, int max) {
        if (value instanceof BigDecimal number) {
            return number.signum() >= 0 && number.compareTo(BigDecimal.valueOf(max)) <= 0;
        }
        if (value instanceof Number number) {
            double converted = number.doubleValue();
            return Double.isFinite(converted) && converted >= 0 && converted <= max;
        }
        return false;
    }

    private static HttpResponse<byte[]> exchange(HttpClient client, URI url, String credential,
            byte[] body, long timeout, int maxBytes, ModelBudget.Call observation) {
        var request = HttpRequest.newBuilder(url).timeout(Duration.ofMillis(timeout))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + credential)
                .POST(new SinglePost(body, observation)).build();
        var receiver = new AtomicReference<BoundedBody>();
        CompletableFuture<HttpResponse<byte[]>> pending;
        observation.dispatch();
        try {
            pending = client.sendAsync(request, info -> {
                String id = info.headers().firstValue("x-request-id")
                        .filter(value -> value.matches("req_[A-Za-z0-9_]{1,124}")).orElse(null);
                var subscriber = new BoundedBody(maxBytes);
                receiver.set(subscriber);
                observation.response(info.statusCode(), id);
                return subscriber;
            });
        } catch (RuntimeException e) {
            throw transportFailure(observation, false, receiver.get(), credential);
        }
        try {
            return pending.get(timeout, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw transportFailure(observation, true, receiver.get(), credential);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw transportFailure(observation, false, receiver.get(), credential);
        } catch (ExecutionException e) {
            throw transportFailure(observation, e.getCause() instanceof java.net.http.HttpTimeoutException,
                    receiver.get(), credential);
        }
    }

    private static Failure transportFailure(ModelBudget.Call observation, boolean deadline,
            BoundedBody receiver, String credential) {
        byte[] partial = receiver == null ? null : safePrefix(receiver.snapshot(), credential);
        Integer status = observation.httpStatus();
        if (status != null && (status < 200 || status >= 300)) return httpFailure(status, partial);
        String code = deadline ? "E_API_TIMEOUT" : receiver == null ? "E_API_TRANSPORT"
                : receiver.limitReached() ? "E_API_RESPONSE_LIMIT" : "E_API_RESPONSE_READ";
        return fail(Kind.INTERRUPTED_UNKNOWN, code,
                "provider request outcome is unconfirmed; automatic retry is disabled", partial);
    }

    private static Failure httpFailure(int status, byte[] raw) {
        Kind kind = switch (status) {
            case 408 -> Kind.TIMEOUT;
            case 425, 429 -> Kind.LIMIT;
            default -> Kind.FAILED;
        };
        return fail(kind, "E_API_HTTP_" + status, "OpenAI returned HTTP " + status, raw);
    }

    /**
     * A provider retry must never receive the generation body again, even if
     * the HTTP implementation tries to restart a failed connection.
     */
    private static final class SinglePost implements HttpRequest.BodyPublisher {
        private final HttpRequest.BodyPublisher delegate;
        private final AtomicBoolean subscribed = new AtomicBoolean();
        private final ModelBudget.Call observation;

        SinglePost(byte[] body, ModelBudget.Call observation) {
            this.observation = observation;
            delegate = HttpRequest.BodyPublishers.ofByteArray(body);
        }
        @Override public long contentLength() { return delegate.contentLength(); }

        @Override public void subscribe(Flow.Subscriber<? super ByteBuffer> subscriber) {
            if (subscribed.compareAndSet(false, true) && observation.beginBody()) {
                delegate.subscribe(subscriber);
                return;
            }
            subscriber.onSubscribe(new Flow.Subscription() {
                @Override public void request(long amount) {}
                @Override public void cancel() {}
            });
            subscriber.onError(new IOException("repeating a Responses POST is disabled"));
        }
    }

    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int limit;
        private final ByteArrayOutputStream received;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private Flow.Subscription subscription;
        private boolean limitReached;

        BoundedBody(int limit) {
            this.limit = limit;
            received = new ByteArrayOutputStream(Math.min(limit, 8192));
        }

        @Override public CompletableFuture<byte[]> getBody() { return result; }

        @Override public synchronized void onSubscribe(Flow.Subscription incoming) {
            if (subscription != null) incoming.cancel();
            else {
                subscription = incoming;
                subscription.request(1);
            }
        }

        @Override public synchronized void onNext(List<ByteBuffer> buffers) {
            if (result.isDone()) return;
            for (var buffer : buffers) {
                while (buffer.hasRemaining() && received.size() <= limit) {
                    int size = Math.min(8192, Math.min(buffer.remaining(), limit - received.size() + 1));
                    var chunk = new byte[size];
                    buffer.get(chunk);
                    received.writeBytes(chunk);
                }
                if (received.size() > limit) {
                    limitReached = true;
                    subscription.cancel();
                    result.completeExceptionally(new IOException("response byte limit exceeded"));
                    return;
                }
            }
            subscription.request(1);
        }

        @Override public synchronized void onError(Throwable e) { result.completeExceptionally(e); }
        @Override public synchronized void onComplete() { result.complete(received.toByteArray()); }
        synchronized boolean limitReached() { return limitReached; }
        synchronized byte[] snapshot() { return received.toByteArray(); }
    }

    private static String credential(Path localEnvRoot) {
        String value = System.getenv(ENV);
        if (value != null && !value.isEmpty()) return validateCredential(value);
        var path = localEnvRoot.resolve(".env.local");
        BasicFileAttributes metadata;
        try {
            metadata = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            throw credentialMissing();
        } catch (IOException e) {
            throw fail(Kind.BLOCKED, "E_CREDENTIAL_FILE", "could not inspect the approved local credential file");
        }
        if (!metadata.isRegularFile() || metadata.size() > MAX_ENV_BYTES) {
            throw fail(Kind.REJECTED, "E_CREDENTIAL_FILE", "local credential file must be regular and within 65536 bytes");
        }
        String content;
        try (var file = Files.newInputStream(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            var bytes = file.readNBytes(MAX_ENV_BYTES + 1);
            if (bytes.length > MAX_ENV_BYTES) {
                throw fail(Kind.REJECTED, "E_CREDENTIAL_FILE", "local credential file exceeds its byte bound");
            }
            content = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw fail(Kind.BLOCKED, "E_CREDENTIAL_ENCODING", "local credential file is not valid UTF-8");
        } catch (IOException | UnsupportedOperationException e) {
            throw fail(Kind.BLOCKED, "E_CREDENTIAL_FILE", "could not read the approved local credential file");
        }
        if (content.startsWith("\ufeff")) content = content.substring(1);
        String found = null;
        String prefix = ENV + "=";
        for (var raw : content.split("\\r?\\n", -1)) {
            var line = raw.strip();
            if (!line.startsWith(prefix)) continue;
            if (found != null) {
                throw fail(Kind.REJECTED, "E_CREDENTIAL_DUPLICATE", "the approved local file repeats OPENAI_API_KEY");
            }
            found = line.substring(prefix.length()).strip();
            if (found.length() >= 2) {
                char quote = found.charAt(0);
                if ((quote == '"' || quote == '\'') && found.charAt(found.length() - 1) == quote) {
                    found = found.substring(1, found.length() - 1);
                }
            }
            if (found.isEmpty()) {
                throw fail(Kind.BLOCKED, "E_CREDENTIAL_EMPTY", "the local OPENAI_API_KEY is empty");
            }
        }
        if (found == null) throw credentialMissing();
        return validateCredential(found);
    }

    private static String validateCredential(String value) {
        if (value.length() <= 1024 && value.matches("sk-[A-Za-z0-9_-]+")) return value;
        throw fail(Kind.BLOCKED, "E_CREDENTIAL_ENCODING", "the configured OpenAI credential format is invalid");
    }

    private static Failure credentialMissing() {
        return fail(Kind.BLOCKED, "E_CREDENTIAL_MISSING", "credential is unavailable in the process or approved local file");
    }

    private static Failure secretResponse() {
        return fail(Kind.FAILED, "E_RESPONSE_SECRET", "provider response contained the credential and was not retained");
    }

    private static void rejectSecret(byte[] raw, String credential) {
        if (hasSecretBytes(raw, credential)) throw secretResponse();
    }

    private static byte[] safePrefix(byte[] raw, String credential) {
        return raw.length == 0 || hasSecretBytes(raw, credential) ? null : raw;
    }

    private static boolean hasSecretBytes(byte[] raw, String credential) {
        var text = new String(raw, StandardCharsets.UTF_8);
        if (text.contains(credential)) return true;
        if (!text.contains("\\u")) return false;
        // Error JSON and partial response bodies can contain escaped ASCII.
        var decoded = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            if (i + 6 <= text.length() && text.charAt(i) == '\\' && text.charAt(i + 1) == 'u') {
                int value = 0;
                int j = i + 2;
                while (j < i + 6) {
                    int digit = Character.digit(text.charAt(j), 16);
                    if (digit < 0) break;
                    value = value * 16 + digit;
                    j++;
                }
                if (j == i + 6) {
                    decoded.append((char) value);
                    i += 5;
                    continue;
                }
            }
            decoded.append(text.charAt(i));
        }
        return decoded.indexOf(credential) >= 0;
    }

    private static boolean hasSecret(Object value, String credential) {
        if (value instanceof String text) return text.contains(credential);
        if (value instanceof List<?> list) return list.stream().anyMatch(item -> hasSecret(item, credential));
        if (value instanceof Map<?, ?> map) {
            return map.entrySet().stream().anyMatch(entry ->
                    hasSecret(entry.getKey(), credential) || hasSecret(entry.getValue(), credential));
        }
        return false;
    }

    private static String extractOutput(Map<String, Object> response) {
        if (!(response.get("output") instanceof List<?> items)) return null;
        int messages = 0;
        var text = new StringBuilder();
        for (var value : items) {
            var item = objectOrEmpty(value);
            if ("reasoning".equals(item.get("type"))) continue;
            if (!"message".equals(item.get("type")) || !"assistant".equals(item.get("role"))
                    || !(item.get("content") instanceof List<?> parts) || ++messages != 1) return null;
            for (var raw : parts) {
                var part = objectOrEmpty(raw);
                if (!"output_text".equals(part.get("type")) || !(part.get("text") instanceof String piece)) return null;
                text.append(piece);
            }
        }
        return messages == 1 && !text.isEmpty() ? text.toString() : null;
    }

    private static Map<String, Object> objectOrEmpty(Object value) {
        return value instanceof Map<?, ?> ? Json.object(value) : Map.of();
    }

    private static String string(Object value) {
        return value instanceof String text ? text : null;
    }

    private static Long tokenCount(Object value) {
        if (!(value instanceof BigDecimal number) || number.scale() != 0 || number.signum() < 0) return null;
        try {
            return number.longValueExact();
        } catch (ArithmeticException e) {
            return null;
        }
    }

    private static String decimalToken(Object value) {
        Long count = tokenCount(value);
        return count == null ? null : count.toString();
    }

    private static Failure fail(Kind kind, String code, String message) {
        return fail(kind, code, message, null);
    }

    private static Failure fail(Kind kind, String code, String message, byte[] raw) {
        return new Failure(kind, code, message, raw);
    }
}
