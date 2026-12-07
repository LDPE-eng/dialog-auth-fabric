package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OfflineMentionServiceTest {
    @TempDir Path tempDir;

    @Test
    void extractsUniqueKnownNonSelfMentionsUpToLimit() throws Exception {
        AccountStore store = new AccountStore(tempDir.resolve("accounts.json"));
        for (String name : List.of("LDP_e", "TheFoT", "Chug_B", "JORDY", "Garri", "Nuggets2303", "Osagovich")) {
            store.register(UUID.randomUUID(), name, "Password123!".toCharArray(), true, () -> true);
        }

        try (OfflineMentionService service = new OfflineMentionService(store, "http://127.0.0.1:1/api/internal/mentions", "tok", "")) {
            List<String> mentions = service.extractKnownMentions(
                    "Привет @ldp_e, @thefot @TheFoT @unknownGuy email@Chug_B.ru @Chug_B @JORDY @garri @Nuggets2303 @Osagovich",
                    "LDP_e");
            assertEquals(List.of("TheFoT", "Chug_B", "JORDY", "Garri", "Nuggets2303"), mentions);
        }
    }

    @Test
    void dispatchesOnlyOfflineMentionsOverHttpAndChecksUnreadCount() throws Exception {
        AccountStore store = new AccountStore(tempDir.resolve("accounts.json"));
        store.register(UUID.randomUUID(), "LDP_e", "Password123!".toCharArray(), true, () -> true);
        store.register(UUID.randomUUID(), "TheFoT", "Password123!".toCharArray(), true, () -> true);
        store.register(UUID.randomUUID(), "Chug_B", "Password123!".toCharArray(), true, () -> true);

        List<String> receivedBodies = new CopyOnWriteArrayList<>();
        List<String> receivedAuth = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/internal/mentions/unread-count", exchange -> {
            receivedAuth.add(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] resp = "{\"unreadCount\":3}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.createContext("/api/internal/mentions", exchange -> {
            receivedAuth.add(exchange.getRequestHeaders().getFirst("Authorization"));
            receivedBodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] resp = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(201, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/internal/mentions";

        try (OfflineMentionService service = new OfflineMentionService(store, baseUrl, "secret-token", "https://gang.ldp-e.ru/profile")) {
            List<String> callbackDelivered = new CopyOnWriteArrayList<>();
            List<String> delivered = service.dispatchOfflineMentions(
                    "LDP_e",
                    "Эй @TheFoT и @Chug_B, заходите в рейд!",
                    name -> name.equalsIgnoreCase("Chug_B"),
                    callbackDelivered::addAll).get(5, TimeUnit.SECONDS);

            assertEquals(List.of("TheFoT"), delivered);
            assertEquals(List.of("TheFoT"), callbackDelivered);
            assertEquals(1, receivedBodies.size());
            assertTrue(receivedBodies.get(0).contains("\"recipient\":\"TheFoT\""));
            assertTrue(receivedBodies.get(0).contains("\"sender\":\"LDP_e\""));

            AtomicInteger unread = new AtomicInteger();
            int count = service.fetchUnreadCount("TheFoT", unread::set).get(5, TimeUnit.SECONDS);
            assertEquals(3, count);
            assertEquals(3, unread.get());
            assertTrue(receivedAuth.stream().allMatch("Bearer secret-token"::equals));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rateLimitsExcessiveMentionsFromSingleSender() throws Exception {
        AccountStore store = new AccountStore(tempDir.resolve("accounts.json"));
        store.register(UUID.randomUUID(), "LDP_e", "Password123!".toCharArray(), true, () -> true);
        store.register(UUID.randomUUID(), "TheFoT", "Password123!".toCharArray(), true, () -> true);

        AtomicInteger postCount = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/internal/mentions", exchange -> {
            postCount.incrementAndGet();
            exchange.sendResponseHeaders(201, -1);
            exchange.close();
        });
        server.start();
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/internal/mentions";
        AtomicLong clock = new AtomicLong(1_000_000_000L);

        try (OfflineMentionService service = new OfflineMentionService(store, baseUrl, "tok", "", clock::get)) {
            for (int i = 0; i < 12; i++) {
                service.dispatchOfflineMentions("LDP_e", "ping @TheFoT #" + i, name -> false, null)
                        .get(5, TimeUnit.SECONDS);
            }
            assertEquals(10, postCount.get());

            clock.addAndGet(TimeUnit.SECONDS.toNanos(61));
            service.dispatchOfflineMentions("LDP_e", "after window @TheFoT", name -> false, null)
                    .get(5, TimeUnit.SECONDS);
            assertEquals(11, postCount.get());
        } finally {
            server.stop(0);
        }
    }
}
