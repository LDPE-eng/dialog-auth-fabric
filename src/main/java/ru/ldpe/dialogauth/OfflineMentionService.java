package ru.ldpe.dialogauth;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class OfflineMentionService implements AutoCloseable {
    private static final Pattern MENTION_PATTERN = Pattern.compile("(?<![A-Za-z0-9_])@([A-Za-z0-9_]{1,16})(?![A-Za-z0-9_])");
    private static final int MAX_MENTIONS_PER_MESSAGE = 5;
    private static final int MAX_MESSAGE_LENGTH = 500;
    private static final int MAX_PER_SENDER_PER_WINDOW = 10;
    private static final long WINDOW_NANOS = Duration.ofMinutes(1).toNanos();
    private static final Gson GSON = new Gson();

    private final AccountStore store;
    private final String webhookBaseUrl;
    private final String bearerToken;
    private final String siteUrl;
    private final HttpClient httpClient;
    private final ExecutorService executor;
    private final LongSupplier nanoClock;
    private final Map<String, Deque<Long>> senderWindows = new ConcurrentHashMap<>();

    public OfflineMentionService(AccountStore store, String webhookBaseUrl, String bearerToken, String siteUrl) {
        this(store, webhookBaseUrl, bearerToken, siteUrl, System::nanoTime);
    }

    OfflineMentionService(AccountStore store, String webhookBaseUrl, String bearerToken, String siteUrl,
                          LongSupplier nanoClock) {
        this.store = store;
        this.webhookBaseUrl = stripTrailingSlash(webhookBaseUrl);
        this.bearerToken = bearerToken;
        this.siteUrl = siteUrl == null ? "" : siteUrl.trim();
        this.nanoClock = nanoClock;
        this.executor = Executors.newFixedThreadPool(2, runnable -> {
            Thread thread = new Thread(runnable, "dialogauth-mentions");
            thread.setDaemon(true);
            return thread;
        });
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .executor(executor)
                .build();
    }

    public List<String> extractKnownMentions(String text, String senderUsername) {
        if (text == null || text.isBlank()) return List.of();
        Matcher matcher = MENTION_PATTERN.matcher(text);
        List<String> recipients = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        while (matcher.find() && recipients.size() < MAX_MENTIONS_PER_MESSAGE) {
            String candidate = matcher.group(1);
            if (senderUsername != null && candidate.equalsIgnoreCase(senderUsername)) continue;
            if (!seen.add(candidate.toLowerCase(Locale.ROOT))) continue;
            try {
                store.findAccount(candidate).ifPresent(info -> recipients.add(info.username()));
            } catch (IOException e) {
                DialogAuth.LOGGER.debug("Failed to look up mentioned player {}", candidate, e);
            }
        }
        return recipients;
    }

    public CompletableFuture<List<String>> dispatchOfflineMentions(String senderUsername, String message,
                                                                   Predicate<String> isOnline,
                                                                   Consumer<List<String>> onDelivered) {
        if (senderUsername == null || senderUsername.isBlank() || message == null || message.isBlank()) {
            return CompletableFuture.completedFuture(List.of());
        }
        List<String> targets = new ArrayList<>();
        for (String recipient : extractKnownMentions(message, senderUsername)) {
            if (!isOnline.test(recipient) && allowSend(senderUsername)) {
                targets.add(recipient);
            }
        }
        if (targets.isEmpty()) {
            return CompletableFuture.completedFuture(List.of());
        }
        String trimmed = message.trim();
        String clipped = trimmed.length() > MAX_MESSAGE_LENGTH ? trimmed.substring(0, MAX_MESSAGE_LENGTH) : trimmed;
        return CompletableFuture.supplyAsync(() -> {
            List<String> delivered = new ArrayList<>();
            for (String recipient : targets) {
                if (postMention(recipient, senderUsername, clipped)) {
                    delivered.add(recipient);
                }
            }
            if (!delivered.isEmpty() && onDelivered != null) {
                onDelivered.accept(List.copyOf(delivered));
            }
            return List.copyOf(delivered);
        }, executor);
    }

    public CompletableFuture<Integer> fetchUnreadCount(String username, IntConsumer onUnread) {
        if (username == null || username.isBlank()) {
            return CompletableFuture.completedFuture(0);
        }
        return CompletableFuture.supplyAsync(() -> {
            int count = queryUnreadCount(username);
            if (count > 0 && onUnread != null) {
                onUnread.accept(count);
            }
            return count;
        }, executor);
    }

    public String siteUrl() {
        return siteUrl;
    }

    private boolean allowSend(String senderUsername) {
        String key = senderUsername.toLowerCase(Locale.ROOT);
        long now = nanoClock.getAsLong();
        Deque<Long> timestamps = senderWindows.computeIfAbsent(key, ignored -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && now - timestamps.peekFirst() >= WINDOW_NANOS) {
                timestamps.removeFirst();
            }
            if (timestamps.size() >= MAX_PER_SENDER_PER_WINDOW) {
                return false;
            }
            timestamps.addLast(now);
            return true;
        }
    }

    private boolean postMention(String recipient, String sender, String message) {
        try {
            JsonObject payload = new JsonObject();
            payload.addProperty("recipient", recipient);
            payload.addProperty("sender", sender);
            payload.addProperty("message", message);
            HttpRequest request = HttpRequest.newBuilder(URI.create(webhookBaseUrl))
                    .timeout(Duration.ofSeconds(4))
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("Authorization", "Bearer " + bearerToken)
                    .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(payload), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return true;
            }
            DialogAuth.LOGGER.warn("Offline mention webhook returned HTTP {} for recipient {}", response.statusCode(), recipient);
            return false;
        } catch (Exception e) {
            DialogAuth.LOGGER.warn("Failed to send offline mention for {}", recipient, e);
            return false;
        }
    }

    private int queryUnreadCount(String username) {
        try {
            String encoded = URLEncoder.encode(username, StandardCharsets.UTF_8);
            URI uri = URI.create(webhookBaseUrl + "/unread-count?username=" + encoded);
            HttpRequest request = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(3))
                    .header("Authorization", "Bearer " + bearerToken)
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() != 200) {
                return 0;
            }
            JsonObject body = GSON.fromJson(response.body(), JsonObject.class);
            if (body != null && body.has("unreadCount")) {
                return Math.max(0, body.get("unreadCount").getAsInt());
            }
            return 0;
        } catch (Exception e) {
            DialogAuth.LOGGER.debug("Failed to fetch unread mention count for {}", username, e);
            return 0;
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
