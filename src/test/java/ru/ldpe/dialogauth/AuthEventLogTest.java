package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class AuthEventLogTest {
    @BeforeEach @AfterEach void clearEvents() {
        AuthEventLog.clear();
    }

    @Test void keepsThirtyNewestEventsPerCaseInsensitiveUsername() {
        AuthEventLog.log("Other", "login_success", "192.0.2.2", "other");
        for (int i = 0; i < 31; i++) {
            AuthEventLog.log(i % 2 == 0 ? "Alice" : "ALICE", "login_failed", "192.0.2.1", "event=" + i);
        }
        List<AuthEventLog.Event> events = AuthEventLog.recent("aLiCe");
        assertEquals(30, events.size());
        assertEquals("event=1", events.getFirst().detail());
        assertEquals("event=30", events.getLast().detail());
        assertEquals("192.0.2.1", events.getFirst().ip());
        assertNotNull(events.getFirst().timestamp());
        assertEquals(1, AuthEventLog.recent("other").size());
    }

    @Test void concurrentWritersRemainBounded() throws Exception {
        int threads = 6;
        CountDownLatch start = new CountDownLatch(1);
        List<Thread> writers = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            int writer = i;
            Thread thread = new Thread(() -> {
                try {
                    start.await();
                    for (int event = 0; event < 40; event++) {
                        AuthEventLog.log("Alice", "login_success", "192.0.2." + writer, "event=" + event);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            writers.add(thread);
            thread.start();
        }
        start.countDown();
        for (Thread writer : writers) writer.join();
        assertEquals(30, AuthEventLog.recent("ALICE").size());
    }
}
