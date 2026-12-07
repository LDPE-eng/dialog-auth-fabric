package ru.ldpe.dialogauth;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class MicrosoftProfileVerifier {
    public enum Decision { ONLINE, OFFLINE }
    public enum FailureReason { RATE_LIMITED, TEMPORARILY_UNAVAILABLE, NETWORK_ERROR, INVALID_RESPONSE, OVERLOADED }

    public static final class LookupFailure extends RuntimeException {
        private final FailureReason reason;

        public LookupFailure(FailureReason reason, String message) {
            super(message);
            this.reason = reason;
        }

        public LookupFailure(FailureReason reason, String message, Throwable cause) {
            super(message, cause);
            this.reason = reason;
        }

        public FailureReason reason() {
            return reason;
        }
    }

    private record CachedProfile(UUID uuid, long expiresAt) {}

    private static final int MAX_ATTEMPTS = 3;
    private static final long FOUND_CACHE_TTL_MS = TimeUnit.MINUTES.toMillis(10);
    private static final long NOT_FOUND_CACHE_TTL_MS = TimeUnit.MINUTES.toMillis(2);
    private static final long MAX_RETRY_DELAY_MS = TimeUnit.SECONDS.toMillis(5);
    private static final ConcurrentHashMap<String, CachedProfile> CACHE = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, CompletableFuture<UUID>> IN_FLIGHT = new ConcurrentHashMap<>();
    private static final AtomicInteger THREAD_ID = new AtomicInteger();
    private static final ThreadPoolExecutor WORKERS = new ThreadPoolExecutor(2, 2, 0, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(32), runnable -> newDaemonThread("dialogauth-mojang-", runnable));
    private static final ScheduledThreadPoolExecutor SCHEDULER = new ScheduledThreadPoolExecutor(1,
            runnable -> newDaemonThread("dialogauth-mojang-retry-", runnable));
    private static volatile String profileUrl = "https://api.mojang.com/users/profiles/minecraft/";
    private static volatile HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static volatile long baseDelayMs = 250;
    private static volatile long maxDelayMs = MAX_RETRY_DELAY_MS;

    private MicrosoftProfileVerifier() {}

    private static Thread newDaemonThread(String namePrefix, Runnable runnable) {
        Thread thread = new Thread(null, runnable, namePrefix + THREAD_ID.incrementAndGet(), 0, false);
        thread.setDaemon(true);
        return thread;
    }

    public static void configure(String baseUrl) {
        String scheme = URI.create(baseUrl).getScheme();
        if (scheme == null || !scheme.equals("http") && !scheme.equals("https") || !baseUrl.endsWith("/")) {
            throw new IllegalArgumentException("microsoft-profile-url must be an HTTP(S) URL ending with /");
        }
        profileUrl = baseUrl;
        CACHE.clear();
        IN_FLIGHT.clear();
        http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    static void configureRetryPolicyForTests(long baseDelayMs, long maxDelayMs) {
        if (baseDelayMs < 0 || maxDelayMs < baseDelayMs) {
            throw new IllegalArgumentException("Retry delays must be non-negative and maxDelayMs >= baseDelayMs");
        }
        MicrosoftProfileVerifier.baseDelayMs = baseDelayMs;
        MicrosoftProfileVerifier.maxDelayMs = Math.min(maxDelayMs, MAX_RETRY_DELAY_MS);
    }

    public static CompletableFuture<Decision> lookup(String username, UUID claimedUuid) {
        String key = username.toLowerCase(Locale.ROOT);
        CachedProfile cached = CACHE.get(key);
        if (cached != null) {
            if (cached.expiresAt() > System.currentTimeMillis()) {
                return CompletableFuture.completedFuture(decision(cached.uuid(), claimedUuid));
            }
            CACHE.remove(key, cached);
        }

        CompletableFuture<UUID> future = new CompletableFuture<>();
        CompletableFuture<UUID> existing = IN_FLIGHT.putIfAbsent(key, future);
        if (existing == null) {
            existing = future;
            future.whenComplete((ignored, error) -> IN_FLIGHT.remove(key, future));
            startAttempt(key, username, future, 1);
        }
        return existing.thenApply(uuid -> decision(uuid, claimedUuid));
    }

    private static Decision decision(UUID mojangUuid, UUID claimedUuid) {
        return mojangUuid != null && mojangUuid.equals(claimedUuid) ? Decision.ONLINE : Decision.OFFLINE;
    }

    private static void startAttempt(String key, String username, CompletableFuture<UUID> future, int attempt) {
        try {
            WORKERS.execute(() -> {
                if (!future.isDone()) runAttempt(key, username, future, attempt);
            });
        } catch (RejectedExecutionException e) {
            future.completeExceptionally(new LookupFailure(
                    FailureReason.OVERLOADED, "Mojang profile lookup worker queue is full", e));
        }
    }

    private static void runAttempt(String key, String username, CompletableFuture<UUID> future, int attempt) {
        HttpResponse<String> response;
        try {
            response = send(username);
        } catch (IOException e) {
            future.completeExceptionally(new LookupFailure(
                    FailureReason.NETWORK_ERROR, "Mojang profile lookup network failure", e));
            return;
        } catch (RuntimeException e) {
            future.completeExceptionally(new LookupFailure(
                    FailureReason.INVALID_RESPONSE, "Mojang profile lookup request failed", e));
            return;
        }

        int status = response.statusCode();
        if (status == 200) {
            UUID uuid;
            try {
                uuid = parseProfile(username, response.body());
            } catch (RuntimeException e) {
                future.completeExceptionally(new LookupFailure(
                        FailureReason.INVALID_RESPONSE, "Invalid Mojang profile response", e));
                return;
            }
            CACHE.put(key, new CachedProfile(uuid, System.currentTimeMillis() + FOUND_CACHE_TTL_MS));
            future.complete(uuid);
            return;
        }
        if (status == 204 || status == 404) {
            CACHE.put(key, new CachedProfile(null, System.currentTimeMillis() + NOT_FOUND_CACHE_TTL_MS));
            future.complete(null);
            return;
        }
        if (status == 429 || status == 500 || status == 502 || status == 503 || status == 504) {
            FailureReason reason = status == 429 ? FailureReason.RATE_LIMITED : FailureReason.TEMPORARILY_UNAVAILABLE;
            if (attempt < MAX_ATTEMPTS) {
                scheduleRetry(key, username, future, attempt + 1, retryDelayMs(attempt, response));
            } else {
                future.completeExceptionally(new LookupFailure(
                        reason, "Mojang profile lookup HTTP " + status + " after " + attempt + " attempts"));
            }
            return;
        }
        future.completeExceptionally(new LookupFailure(
                FailureReason.INVALID_RESPONSE, "Mojang profile lookup HTTP " + status));
    }

    private static HttpResponse<String> send(String username) throws IOException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(profileUrl + username))
                .timeout(Duration.ofSeconds(8)).GET().build();
        try {
            return http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Mojang profile lookup interrupted", e);
        }
    }

    private static UUID parseProfile(String username, String body) {
        JsonObject profile = JsonParser.parseString(body).getAsJsonObject();
        if (!username.equalsIgnoreCase(profile.get("name").getAsString())) {
            throw new IllegalArgumentException("Mojang profile name mismatch");
        }
        String id = profile.get("id").getAsString();
        if (!id.matches("[0-9a-fA-F]{32}")) throw new IllegalArgumentException("Invalid Mojang UUID");
        return UUID.fromString(id.replaceFirst("(.{8})(.{4})(.{4})(.{4})(.{12})", "$1-$2-$3-$4-$5"));
    }

    private static void scheduleRetry(String key, String username, CompletableFuture<UUID> future,
            int attempt, long delayMs) {
        try {
            SCHEDULER.schedule(() -> startAttempt(key, username, future, attempt), delayMs, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            future.completeExceptionally(new LookupFailure(
                    FailureReason.OVERLOADED, "Mojang profile lookup retry scheduler is unavailable", e));
        }
    }

    private static long retryDelayMs(int attempt, HttpResponse<?> response) {
        long maxDelay = maxDelayMs;
        long delay = baseDelayMs;
        for (int i = 1; i < attempt && delay < maxDelay; i++) {
            delay = delay > maxDelay - delay ? maxDelay : delay * 2;
        }
        long jitterCap = Math.min(150, delay);
        long jitter = jitterCap == 0 ? 0 : ThreadLocalRandom.current().nextLong(jitterCap + 1);
        delay = delay > maxDelay - jitter ? maxDelay : delay + jitter;
        return Math.max(delay, retryAfterMs(response, maxDelay));
    }

    private static long retryAfterMs(HttpResponse<?> response, long maxDelay) {
        String value = response.headers().firstValue("Retry-After").orElse("").trim();
        if (value.isEmpty() || !value.chars().allMatch(Character::isDigit)) return 0;
        try {
            long millis = Math.multiplyExact(Long.parseLong(value), 1000L);
            return Math.min(maxDelay, millis);
        } catch (NumberFormatException | ArithmeticException e) {
            return maxDelay;
        }
    }
}
