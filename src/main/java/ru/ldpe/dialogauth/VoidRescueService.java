package ru.ldpe.dialogauth;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;
import java.io.IOException;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import net.minecraft.core.BlockPos;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.phys.Vec3;

public final class VoidRescueService {
    private static final long SERVER_TIMEOUT_SECONDS = 3;
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final Type STORE_TYPE = new TypeToken<Map<String, OfflineVoidRecord>>() {}.getType();

    private final Map<String, OfflineVoidRecord> offlineRecords = new ConcurrentHashMap<>();
    private final Object fileLock = new Object();
    private volatile Path storagePath;
    private volatile MinecraftServer server;

    public VoidRescueService() {}

    public VoidRescueService(Path storagePath) {
        this.storagePath = storagePath;
        load();
    }

    void configureStorage(Path path) {
        this.storagePath = path;
        load();
    }

    void serverStarted(MinecraftServer server) {
        this.server = server;
    }

    void serverStopped(MinecraftServer server) {
        if (this.server == server) this.server = null;
    }

    MinecraftServer server() {
        return server;
    }

    public record LiveState(boolean online, String dimension, double x, double y, double z,
                            float health, float maxHealth, int foodLevel, int experienceLevel,
                            boolean fallingIntoVoid, boolean hasSolidBlockBelow, boolean canEmergencyTeleport) {
        static LiveState offline() {
            return new LiveState(false, "", 0, 0, 0, 0, 0, 0, 0, false, false, false);
        }
    }

    public record TeleportResult(boolean ok, String error, String message) {}

    public record OfflineVoidRecord(String username, String dimension, double x, double y, double z,
                                    float health, float maxHealth, int foodLevel, int experienceLevel,
                                    boolean rescueArmed) {}

    public void onPlayerDisconnect(ServerPlayer player) {
        String key = key(player.getGameProfile().name());
        ServerLevel level = player.level();
        boolean solidBelow = hasSolidBlockBelow(player, level);
        boolean inVoid = player.isAlive() && !player.isSpectator() && !player.getAbilities().mayfly && !solidBelow;
        if (inVoid) {
            OfflineVoidRecord record = new OfflineVoidRecord(
                    player.getGameProfile().name(),
                    level.dimension().identifier().toString(),
                    player.getX(),
                    player.getY(),
                    player.getZ(),
                    player.getHealth(),
                    player.getMaxHealth(),
                    player.getFoodData().getFoodLevel(),
                    player.experienceLevel,
                    false);
            offlineRecords.put(key, record);
            save();
            DialogAuth.LOGGER.info("Recorded offline void state for {} at {} ({}, {}, {})",
                    record.username(), record.dimension(), (int) record.x(), (int) record.y(), (int) record.z());
        } else if (offlineRecords.remove(key) != null) {
            save();
        }
    }

    public void onPlayerJoin(ServerPlayer player) {
        String key = key(player.getGameProfile().name());
        OfflineVoidRecord record = offlineRecords.remove(key);
        if (record == null) return;
        save();
        if (!record.rescueArmed()) return;

        MinecraftServer current = server;
        if (current == null) return;
        ServerLevel overworld = current.overworld();
        BlockPos spawn = player.adjustSpawnLocation(overworld, overworld.getRespawnData().pos());
        player.fallDistance = 0;
        player.setDeltaMovement(Vec3.ZERO);
        boolean teleported = player.teleportTo(overworld, spawn.getX() + 0.5, spawn.getY(), spawn.getZ() + 0.5,
                Set.of(), player.getYRot(), player.getXRot(), true);
        if (teleported) {
            player.fallDistance = 0;
            player.setDeltaMovement(Vec3.ZERO);
            player.sendSystemMessage(Component.literal("Dialog Auth: вы спасены из пустоты и телепортированы на спавн."));
            AuthEventLog.log(player.getGameProfile().name(), "emergency_teleport", "join",
                    "overworld_spawn=" + spawn.toShortString());
        }
    }

    public LiveState inspectPlayer(String username) {
        if (username == null || username.isBlank()) return LiveState.offline();
        MinecraftServer current = server;
        if (current != null) {
            LiveState onlineState = submit(current, () -> {
                ServerPlayer player = findPlayer(current, username);
                return player == null ? null : inspectOnline(player);
            });
            if (onlineState != null) return onlineState;
        }
        OfflineVoidRecord record = offlineRecords.get(key(username));
        if (record == null) return LiveState.offline();
        return new LiveState(false, record.dimension(), record.x(), record.y(), record.z(),
                record.health(), record.maxHealth(), record.foodLevel(), record.experienceLevel(),
                true, false, !record.rescueArmed());
    }

    public TeleportResult emergencyTeleport(String username) {
        return emergencyTeleport(username, "unknown");
    }

    public TeleportResult emergencyTeleport(String username, String ip) {
        if (username == null || username.isBlank()) {
            return new TeleportResult(false, "invalid_username", "Некорректный ник игрока.");
        }
        MinecraftServer current = server;
        if (current != null) {
            boolean online = submit(current, () -> findPlayer(current, username) != null);
            if (online) {
                return new TeleportResult(false, "player_online",
                        "Выйдите с сервера, чтобы активировать экстренный телепорт через профиль.");
            }
        }
        String k = key(username);
        OfflineVoidRecord record = offlineRecords.get(k);
        if (record == null) {
            return new TeleportResult(false, "not_falling_into_void",
                    "Экстренный телепорт доступен только после выхода во время падения в бездну.");
        }
        if (record.rescueArmed()) {
            return new TeleportResult(true, null,
                    "Спасение уже активировано — зайдите на сервер, и вы окажетесь на спавне.");
        }
        OfflineVoidRecord armed = new OfflineVoidRecord(
                record.username(), record.dimension(), record.x(), record.y(), record.z(),
                record.health(), record.maxHealth(), record.foodLevel(), record.experienceLevel(),
                true);
        offlineRecords.put(k, armed);
        save();
        AuthEventLog.log(record.username(), "emergency_teleport", ip,
                "armed_for_next_join=" + record.dimension());
        return new TeleportResult(true, null,
                "Спасение активировано! При следующем входе на сервер вы окажетесь на спавне без урона.");
    }

    private static ServerPlayer findPlayer(MinecraftServer server, String username) {
        if (username == null) return null;
        return server.getPlayerList().getPlayers().stream()
                .filter(player -> player.getGameProfile().name().equalsIgnoreCase(username))
                .findFirst().orElse(null);
    }

    private static LiveState inspectOnline(ServerPlayer player) {
        ServerLevel level = player.level();
        boolean solidBelow = hasSolidBlockBelow(player, level);
        boolean falling = player.isAlive() && !player.isSpectator() && !player.getAbilities().mayfly && !solidBelow
                && (player.getDeltaMovement().y < -0.15 || player.fallDistance > 2.5f
                || player.getY() < level.getMinY() + 8);
        return new LiveState(true, level.dimension().identifier().toString(), player.getX(), player.getY(), player.getZ(),
                player.getHealth(), player.getMaxHealth(), player.getFoodData().getFoodLevel(), player.experienceLevel,
                falling, solidBelow, false);
    }

    private static boolean hasSolidBlockBelow(ServerPlayer player, ServerLevel level) {
        BlockPos origin = player.blockPosition();
        BlockPos.MutableBlockPos position = origin.mutable();
        for (int y = origin.getY(); y >= level.getMinY(); y--) {
            position.set(origin.getX(), y, origin.getZ());
            var state = level.getBlockState(position);
            if (!state.getCollisionShape(level, position).isEmpty() || !state.getFluidState().isEmpty()) return true;
        }
        return false;
    }

    private void load() {
        Path path = storagePath;
        if (path == null || !Files.isRegularFile(path)) return;
        synchronized (fileLock) {
            try {
                Map<String, OfflineVoidRecord> loaded = GSON.fromJson(
                        Files.readString(path, StandardCharsets.UTF_8), STORE_TYPE);
                offlineRecords.clear();
                if (loaded != null) {
                    loaded.forEach((k, v) -> {
                        if (k != null && v != null && v.username() != null) {
                            offlineRecords.put(key(k), v);
                        }
                    });
                }
            } catch (Exception e) {
                DialogAuth.LOGGER.warn("Could not read void rescue state from {}: {}", path, e.getMessage());
            }
        }
    }

    private void save() {
        Path path = storagePath;
        if (path == null) return;
        synchronized (fileLock) {
            try {
                Files.createDirectories(path.getParent());
                Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
                Files.writeString(tmp, GSON.toJson(new HashMap<>(offlineRecords), STORE_TYPE), StandardCharsets.UTF_8);
                Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                DialogAuth.LOGGER.warn("Could not save void rescue state to {}: {}", path, e.getMessage());
            }
        }
    }

    private static String key(String username) {
        return username.toLowerCase(Locale.ROOT);
    }

    private static <T> T submit(MinecraftServer server, Supplier<T> action) {
        CompletableFuture<T> future = server.submit(action);
        try {
            return future.get(SERVER_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new IllegalStateException("server_timeout", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            future.cancel(true);
            throw new IllegalStateException("server_interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtime) throw runtime;
            throw new IllegalStateException("server_task_failed", cause);
        }
    }
}
