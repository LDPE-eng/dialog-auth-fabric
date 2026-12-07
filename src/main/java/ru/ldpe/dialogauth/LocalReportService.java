package ru.ldpe.dialogauth;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.LongSupplier;

public final class LocalReportService implements AutoCloseable {
    private static final int CHAT_BUFFER_CAPACITY = 40;
    private static final int CHAT_CONTEXT_LINES = 15;
    private static final int MAX_REASON_LENGTH = 500;
    private static final int MAX_REPORTS_PER_WINDOW = 3;
    private static final long WINDOW_NANOS = Duration.ofMinutes(10).toNanos();
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    private static final Gson GSON = new Gson();

    private final String webhookUrl;
    private final String bearerToken;
    private final HttpClient httpClient;
    private final ExecutorService executor;
    private final LongSupplier nanoClock;
    private final Deque<String> chatBuffer = new ArrayDeque<>(CHAT_BUFFER_CAPACITY);
    private final Map<String, Deque<Long>> reporterWindows = new ConcurrentHashMap<>();

    public record SubmitResult(boolean ok, int reportId, String message) {}

    public LocalReportService(String webhookUrl, String bearerToken) {
        this(webhookUrl, bearerToken, System::nanoTime);
    }

    LocalReportService(String webhookUrl, String bearerToken, LongSupplier nanoClock) {
        this.webhookUrl = stripTrailingSlash(webhookUrl);
        this.bearerToken = bearerToken;
        this.nanoClock = nanoClock;
        this.executor = Executors.newFixedThreadPool(2, runnable -> {
            Thread thread = new Thread(runnable, "dialogauth-reports");
            thread.setDaemon(true);
            return thread;
        });
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .executor(executor)
                .build();
    }

    public void recordChatMessage(String sender, String content) {
        if (sender == null || sender.isBlank() || content == null || content.isBlank()) return;
        String clean = content.replace('\n', ' ').replace('\r', ' ').trim();
        if (clean.length() > 240) clean = clean.substring(0, 240) + "...";
        String line = "[" + TIME_FORMAT.format(Instant.now()) + "] <" + sender + "> " + clean;
        synchronized (chatBuffer) {
            if (chatBuffer.size() >= CHAT_BUFFER_CAPACITY) {
                chatBuffer.removeFirst();
            }
            chatBuffer.addLast(line);
        }
    }

    public String recentChatContext() {
        List<String> lines;
        synchronized (chatBuffer) {
            int skip = Math.max(0, chatBuffer.size() - CHAT_CONTEXT_LINES);
            lines = new ArrayList<>(Math.min(CHAT_CONTEXT_LINES, chatBuffer.size()));
            int idx = 0;
            for (String line : chatBuffer) {
                if (idx++ >= skip) lines.add(line);
            }
        }
        return String.join("\n", lines);
    }

    public CompletableFuture<SubmitResult> submitReport(String reporter, String target, String reason,
                                                        String locationInfo) {
        String cleanReporter = reporter == null ? "" : reporter.trim();
        String cleanTarget = target == null ? "" : target.trim();
        String cleanReason = reason == null ? "" : reason.trim();

        if (cleanReporter.isEmpty() || cleanTarget.isEmpty()) {
            return CompletableFuture.completedFuture(new SubmitResult(false, 0, "Укажите ник игрока."));
        }
        if (cleanReporter.equalsIgnoreCase(cleanTarget)) {
            return CompletableFuture.completedFuture(new SubmitResult(false, 0, "Нельзя отправить жалобу на самого себя."));
        }
        if (cleanReason.length() < 3) {
            return CompletableFuture.completedFuture(new SubmitResult(false, 0, "Опишите причину жалобы (минимум 3 символа)."));
        }
        if (cleanReason.length() > MAX_REASON_LENGTH) {
            cleanReason = cleanReason.substring(0, MAX_REASON_LENGTH);
        }
        if (!allowReport(cleanReporter)) {
            return CompletableFuture.completedFuture(new SubmitResult(false, 0,
                    "Слишком много жалоб за последние 10 минут. Подождите немного."));
        }

        String context = recentChatContext();
        String finalReason = cleanReason;
        String finalLocation = locationInfo == null ? "" : locationInfo.trim();

        return CompletableFuture.supplyAsync(() -> sendHttp(cleanReporter, cleanTarget, finalReason, finalLocation, context),
                executor);
    }

    private SubmitResult sendHttp(String reporter, String target, String reason, String locationInfo, String chatContext) {
        try {
            JsonObject payload = new JsonObject();
            payload.addProperty("reporter", reporter);
            payload.addProperty("target", target);
            payload.addProperty("reason", reason);
            payload.addProperty("locationInfo", locationInfo);
            payload.addProperty("chatContext", chatContext);

            HttpRequest request = HttpRequest.newBuilder(URI.create(webhookUrl))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("Authorization", "Bearer " + bearerToken)
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(payload), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                int id = 0;
                try {
                    JsonObject body = GSON.fromJson(response.body(), JsonObject.class);
                    if (body != null && body.has("id")) id = body.get("id").getAsInt();
                } catch (Exception ignored) {}
                return new SubmitResult(true, id, "Жалоба отправлена локальному администратору.");
            }
            DialogAuth.LOGGER.warn("Local report webhook returned HTTP {}", response.statusCode());
            return new SubmitResult(false, 0, "Не удалось доставить жалобу на сайт (HTTP " + response.statusCode() + ").");
        } catch (Exception e) {
            DialogAuth.LOGGER.warn("Failed to send local report", e);
            return new SubmitResult(false, 0, "Ошибка отправки жалобы локальному администратору.");
        }
    }

    private boolean allowReport(String reporter) {
        String key = reporter.toLowerCase(Locale.ROOT);
        long now = nanoClock.getAsLong();
        Deque<Long> window = reporterWindows.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (window) {
            while (!window.isEmpty() && now - window.peekFirst() >= WINDOW_NANOS) {
                window.removeFirst();
            }
            if (window.size() >= MAX_REPORTS_PER_WINDOW) {
                return false;
            }
            window.addLast(now);
            return true;
        }
    }

    private static String stripTrailingSlash(String url) {
        String trimmed = url == null ? "" : url.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }
}
