package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class MicrosoftProfileVerifierTest {
    private HttpServer server;
    private HttpHandler handler;
    private final UUID onlineUuid = UUID.randomUUID();

    @BeforeEach void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/profiles/", exchange -> handler.handle(exchange));
        server.start();
        MicrosoftProfileVerifier.configure("http://127.0.0.1:" + server.getAddress().getPort() + "/profiles/");
        MicrosoftProfileVerifier.configureRetryPolicyForTests(1, 2);
    }

    @AfterEach void stop() {
        server.stop(0);
    }

    @Test void onlineProfileMatchesAndMismatchedClaimUsesCache() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        handler = exchange -> {
            requests.incrementAndGet();
            respondProfile(exchange, "Alice", onlineUuid);
        };

        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE,
                await(MicrosoftProfileVerifier.lookup("Alice", onlineUuid)));
        assertEquals(MicrosoftProfileVerifier.Decision.OFFLINE,
                await(MicrosoftProfileVerifier.lookup("alice", UUID.randomUUID())));
        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE,
                await(MicrosoftProfileVerifier.lookup("ALICE", onlineUuid)));
        assertEquals(1, requests.get());
    }

    @Test void notFoundProfileIsOfflineAndUsesShortLivedCache() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        handler = exchange -> {
            requests.incrementAndGet();
            respondStatus(exchange, 404);
        };

        assertEquals(MicrosoftProfileVerifier.Decision.OFFLINE,
                await(MicrosoftProfileVerifier.lookup("Unknown", onlineUuid)));
        assertEquals(MicrosoftProfileVerifier.Decision.OFFLINE,
                await(MicrosoftProfileVerifier.lookup("unknown", UUID.randomUUID())));
        assertEquals(1, requests.get());
    }

    @Test void rateLimitWithRetryAfterIsRetriedAndThenSucceeds() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        handler = exchange -> {
            if (requests.getAndIncrement() == 0) {
                exchange.getResponseHeaders().set("Retry-After", "0");
                respondStatus(exchange, 429);
            } else {
                respondProfile(exchange, "Alice", onlineUuid);
            }
        };

        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE,
                await(MicrosoftProfileVerifier.lookup("Alice", onlineUuid)));
        assertEquals(2, requests.get());
    }

    @Test void persistentRateLimitFailsClosedAfterExactlyThreeAttempts() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        handler = exchange -> {
            requests.incrementAndGet();
            exchange.getResponseHeaders().set("Retry-After", "0");
            respondStatus(exchange, 429);
        };

        CompletableFuture<MicrosoftProfileVerifier.Decision> lookup =
                MicrosoftProfileVerifier.lookup("Alice", onlineUuid);
        MicrosoftProfileVerifier.LookupFailure failure = awaitFailure(lookup);

        assertEquals(MicrosoftProfileVerifier.FailureReason.RATE_LIMITED, failure.reason());
        assertEquals(3, requests.get());
        assertTrue(lookup.isCompletedExceptionally());
    }

    @Test void concurrentCanonicalUsernamesShareOneRequest() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        CountDownLatch requestStarted = new CountDownLatch(1);
        CountDownLatch releaseResponse = new CountDownLatch(1);
        handler = exchange -> {
            requests.incrementAndGet();
            requestStarted.countDown();
            try {
                if (!releaseResponse.await(5, TimeUnit.SECONDS)) {
                    respondStatus(exchange, 503);
                    return;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                respondStatus(exchange, 503);
                return;
            }
            respondProfile(exchange, "Alice", onlineUuid);
        };

        CompletableFuture<MicrosoftProfileVerifier.Decision> first =
                MicrosoftProfileVerifier.lookup("Alice", onlineUuid);
        CompletableFuture<MicrosoftProfileVerifier.Decision> second;
        try {
            assertTrue(requestStarted.await(2, TimeUnit.SECONDS));
            second = MicrosoftProfileVerifier.lookup("ALICE", onlineUuid);
        } finally {
            releaseResponse.countDown();
        }

        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE, await(first));
        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE, await(second));
        assertEquals(1, requests.get());
    }

    @Test void transientFailureDoesNotPoisonCacheAndCompletesOnlyOnce() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        handler = exchange -> {
            if (requests.getAndIncrement() < 3) {
                respondStatus(exchange, 503);
            } else {
                respondProfile(exchange, "Alice", onlineUuid);
            }
        };

        MicrosoftProfileVerifier.LookupFailure failure = awaitFailure(
                MicrosoftProfileVerifier.lookup("Alice", onlineUuid));
        assertEquals(MicrosoftProfileVerifier.FailureReason.TEMPORARILY_UNAVAILABLE, failure.reason());
        assertEquals(3, requests.get());

        AtomicInteger completions = new AtomicInteger();
        CompletableFuture<MicrosoftProfileVerifier.Decision> recovered =
                MicrosoftProfileVerifier.lookup("Alice", onlineUuid);
        recovered.whenComplete((decision, error) -> completions.incrementAndGet());
        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE, await(recovered));
        assertEquals(MicrosoftProfileVerifier.Decision.ONLINE,
                await(MicrosoftProfileVerifier.lookup("Alice", onlineUuid)));
        assertEquals(4, requests.get());
        assertEquals(1, completions.get());
    }

    @Test void invalidProfileUrlIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> MicrosoftProfileVerifier.configure("file:///tmp/profile"));
        assertThrows(IllegalArgumentException.class, () -> MicrosoftProfileVerifier.configure("https://example.com/no-slash"));
    }

    private static MicrosoftProfileVerifier.Decision await(
            CompletableFuture<MicrosoftProfileVerifier.Decision> future) throws Exception {
        return future.get(5, TimeUnit.SECONDS);
    }

    private static MicrosoftProfileVerifier.LookupFailure awaitFailure(CompletableFuture<?> future) throws Exception {
        ExecutionException error = assertThrows(ExecutionException.class, () -> future.get(5, TimeUnit.SECONDS));
        return assertInstanceOf(MicrosoftProfileVerifier.LookupFailure.class, error.getCause());
    }

    private static void respondProfile(HttpExchange exchange, String name, UUID uuid) throws IOException {
        byte[] body = ("{\"id\":\"" + uuid.toString().replace("-", "") + "\",\"name\":\"" + name + "\"}")
                .getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    private static void respondStatus(HttpExchange exchange, int status) throws IOException {
        exchange.sendResponseHeaders(status, -1);
        exchange.close();
    }
}
