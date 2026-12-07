package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class LocalReportServiceTest {
    @Test
    void recordsRecentChatContextAndSendsReportOverHttp() throws Exception {
        List<String> bodies = new CopyOnWriteArrayList<>();
        List<String> authHeaders = new CopyOnWriteArrayList<>();
        AtomicInteger nextId = new AtomicInteger(10);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/internal/reports", exchange -> {
            authHeaders.add(exchange.getRequestHeaders().getFirst("Authorization"));
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] resp = ("{\"ok\":true,\"id\":" + nextId.incrementAndGet() + "}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(201, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/internal/reports";

        try (LocalReportService service = new LocalReportService(url, "tok-secret")) {
            service.recordChatMessage("Griefer", "я сломаю твой дом");
            service.recordChatMessage("Victim", "не надо");

            var selfResult = service.submitReport("Victim", "victim", "тест", "").get(5, TimeUnit.SECONDS);
            assertFalse(selfResult.ok());

            var shortResult = service.submitReport("Victim", "Griefer", "а", "").get(5, TimeUnit.SECONDS);
            assertFalse(shortResult.ok());

            var result = service.submitReport("Victim", "Griefer", "Гриферит базу", "minecraft:overworld (10, 64, -20)")
                    .get(5, TimeUnit.SECONDS);
            assertTrue(result.ok());
            assertEquals(11, result.reportId());
            assertEquals(1, bodies.size());
            assertTrue(bodies.get(0).contains("\"reporter\":\"Victim\""));
            assertTrue(bodies.get(0).contains("\"target\":\"Griefer\""));
            assertTrue(bodies.get(0).contains("я сломаю твой дом"));
            assertEquals("Bearer tok-secret", authHeaders.get(0));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rateLimitsReportsPerSender() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/internal/reports", exchange -> {
            byte[] resp = "{\"ok\":true,\"id\":1}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(201, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/internal/reports";
        AtomicLong clock = new AtomicLong(1_000_000_000L);

        try (LocalReportService service = new LocalReportService(url, "tok", clock::get)) {
            assertTrue(service.submitReport("Alice", "Bob", "Причина 1", "").get(5, TimeUnit.SECONDS).ok());
            assertTrue(service.submitReport("Alice", "Bob", "Причина 2", "").get(5, TimeUnit.SECONDS).ok());
            assertTrue(service.submitReport("Alice", "Bob", "Причина 3", "").get(5, TimeUnit.SECONDS).ok());
            assertFalse(service.submitReport("Alice", "Bob", "Причина 4", "").get(5, TimeUnit.SECONDS).ok());

            clock.addAndGet(TimeUnit.MINUTES.toNanos(11));
            assertTrue(service.submitReport("Alice", "Bob", "После окна", "").get(5, TimeUnit.SECONDS).ok());
        } finally {
            server.stop(0);
        }
    }
}
