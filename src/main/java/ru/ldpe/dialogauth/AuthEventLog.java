package ru.ldpe.dialogauth;

import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import net.minecraft.network.Connection;
import ru.ldpe.dialogauth.mixin.ClientConnectionAccessorMixin;

public final class AuthEventLog {
    private static final int EVENT_LIMIT = 30;
    private static final Map<String, ArrayDeque<Event>> EVENTS = new HashMap<>();

    private AuthEventLog() {}

    public record Event(String timestamp, String type, String ip, String detail) {}

    public static void log(String username, String type, String ip, String detail) {
        String canonical = username == null ? "unknown" : username.toLowerCase(Locale.ROOT);
        Event event = new Event(Instant.now().toString(), type, ip == null || ip.isBlank() ? "unknown" : ip,
                detail == null ? "" : detail);
        synchronized (EVENTS) {
            ArrayDeque<Event> events = EVENTS.computeIfAbsent(canonical, ignored -> new ArrayDeque<>());
            if (events.size() == EVENT_LIMIT) events.removeFirst();
            events.addLast(event);
        }
        DialogAuth.LOGGER.info("Auth event user={} type={} ip={} detail={}", canonical, event.type(), event.ip(),
                event.detail());
    }

    public static List<Event> recent(String username) {
        String canonical = username == null ? "unknown" : username.toLowerCase(Locale.ROOT);
        synchronized (EVENTS) {
            var events = EVENTS.get(canonical);
            return events == null ? List.of() : List.copyOf(new ArrayList<>(events));
        }
    }

    public static String remoteIp(Connection connection) {
        var channel = ((ClientConnectionAccessorMixin) connection).dialogauth$getChannel();
        if (channel.remoteAddress() instanceof InetSocketAddress address) {
            return address.getAddress() == null ? address.getHostString() : address.getAddress().getHostAddress();
        }
        return "local";
    }

    static void clear() {
        synchronized (EVENTS) {
            EVENTS.clear();
        }
    }
}
