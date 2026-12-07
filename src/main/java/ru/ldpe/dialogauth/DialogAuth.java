package ru.ldpe.dialogauth;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import net.fabricmc.api.EnvType;
import net.fabricmc.api.ModInitializer;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.message.v1.ServerMessageEvents;
import net.fabricmc.fabric.api.networking.v1.FabricServerConfigurationPacketListenerImpl;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.ChatFormatting;
import net.minecraft.core.UUIDUtil;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import ru.ldpe.dialogauth.mixin.ServerCommonNetworkHandlerAccessorMixin;
import ru.ldpe.dialogauth.mixin.ServerConfigurationNetworkHandlerAccessorMixin;

public final class DialogAuth implements ModInitializer {
    public static final Logger LOGGER = LoggerFactory.getLogger("DialogAuth");
    private static final Map<ServerConfigurationPacketListenerImpl, AuthTask> AUTH_TASKS = new ConcurrentHashMap<>();
    private static AuthService service;
    private static ResetApiServer resetApiServer;
    private static VoidRescueService voidRescueService;
    private static OfflineMentionService offlineMentionService;
    private static LocalReportService localReportService;
    private static boolean onlineMode;
    private static boolean microsoftAuth;
    private static boolean companionAuthUi;
    private static boolean encryptedOffline;
    private static DialogAuthIdentity identity;
    private static String clientDownloadUrl = "";
    private static String serverId = "";

    @Override
    public void onInitialize() {
        DialogAuthPayloads.initialize();
        if (FabricLoader.getInstance().getEnvironmentType() != EnvType.SERVER) return;
        var configDirectory = FabricLoader.getInstance().getConfigDir().resolve("dialogauth");
        DialogAuthConfig config;
        try {
            config = DialogAuthConfig.load(FabricLoader.getInstance().getGameDir().resolve("server.properties"),
                    configDirectory.resolve("config.properties"));
            onlineMode = config.onlineMode();
            microsoftAuth = onlineMode && config.microsoftAuth();
            companionAuthUi = config.authUi().equals("companion");
            encryptedOffline = (!onlineMode || microsoftAuth) && config.allowOfflineMode() && config.requireEncryptedAuth();
            clientDownloadUrl = config.clientDownloadUrl();
            serverId = config.serverId();
            if (microsoftAuth) MicrosoftProfileVerifier.configure(config.microsoftProfileUrl());
            if (encryptedOffline || companionAuthUi) identity = new DialogAuthIdentity(configDirectory);
        } catch (Exception e) {
            throw new IllegalStateException("Could not load Dialog Auth configuration", e);
        }
        ServerLifecycleEvents.SERVER_STARTING.register(server -> generateClientDistribution(config));
        voidRescueService = new VoidRescueService(configDirectory.resolve("void-rescue.json"));
        ServerLifecycleEvents.SERVER_STARTED.register(voidRescueService::serverStarted);
        ServerLifecycleEvents.SERVER_STOPPED.register(voidRescueService::serverStopped);
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            ServerPlayer player = handler.getPlayer();
            voidRescueService.onPlayerJoin(player);
            if (offlineMentionService != null) {
                String playerName = player.getGameProfile().name();
                offlineMentionService.fetchUnreadCount(playerName, count -> server.execute(() -> {
                    ServerPlayer onlinePlayer = server.getPlayerList().getPlayer(player.getUUID());
                    if (onlinePlayer == null) return;
                    String link = offlineMentionService.siteUrl();
                    String suffix = link.isEmpty() ? "профиле на сайте." : link;
                    onlinePlayer.sendSystemMessage(Component.literal(
                            "[GANG] Пока вас не было, вас упомянули (" + count + "). Подробности в " + suffix)
                            .withStyle(ChatFormatting.GOLD));
                }));
            }
        });
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) ->
                voidRescueService.onPlayerDisconnect(handler.getPlayer()));
        AccountStore store = new AccountStore(configDirectory.resolve("accounts.json"));
        if (!config.mentionsWebhookUrl().isEmpty() && !config.effectiveMentionsToken().isEmpty()) {
            offlineMentionService = new OfflineMentionService(
                    store,
                    config.mentionsWebhookUrl(),
                    config.effectiveMentionsToken(),
                    config.mentionsSiteUrl());
            LOGGER.info("Offline @mention notifications enabled -> {}", config.mentionsWebhookUrl());
        }
        if (!config.reportsWebhookUrl().isEmpty() && !config.effectiveMentionsToken().isEmpty()) {
            localReportService = new LocalReportService(
                    config.reportsWebhookUrl(),
                    config.effectiveMentionsToken());
            ReportCommand.register(store, localReportService);
            LOGGER.info("Local /report system enabled -> {}", config.reportsWebhookUrl());
        }
        if (offlineMentionService != null || localReportService != null) {
            ServerMessageEvents.CHAT_MESSAGE.register((chatMessage, senderPlayer, params) -> {
                var server = senderPlayer.level().getServer();
                if (server == null) return;
                String senderName = senderPlayer.getGameProfile().name();
                String content = chatMessage.signedContent();
                if (localReportService != null) {
                    localReportService.recordChatMessage(senderName, content);
                }
                if (offlineMentionService != null) {
                    offlineMentionService.dispatchOfflineMentions(
                            senderName,
                            content,
                            recipient -> server.getPlayerList().getPlayerByName(recipient) != null,
                            delivered -> server.execute(() -> {
                                ServerPlayer onlineSender = server.getPlayerList().getPlayer(senderPlayer.getUUID());
                                if (onlineSender == null) return;
                                String names = String.join(", ", delivered);
                                onlineSender.sendSystemMessage(Component.literal(
                                        "[GANG] Игрок(и) " + names + " не в сети — уведомление отправлено на сайт.")
                                        .withStyle(ChatFormatting.GRAY));
                            }));
                }
            });
        }
        service = new AuthService(store, new RateLimiter(System::nanoTime, 16384), 2, 32,
                exception -> LOGGER.error("Authentication storage failure", exception),
                onlineMode && !microsoftAuth, config.allowOfflineMode(), LOGGER::warn);
        if (microsoftAuth) LOGGER.info("Hybrid authentication enabled: first login and per-account 2FA still require Dialog Auth");
        if (!onlineMode || microsoftAuth) {
            if (encryptedOffline) {
                LOGGER.warn("Offline authentication requires the companion mod and encrypted password responses");
            } else if (config.allowOfflineMode()) {
                LOGGER.warn("Offline authentication is enabled without companion encryption: Microsoft does not verify usernames, "
                        + "an unregistered name can be claimed, and dialog passwords travel unencrypted");
            } else {
                LOGGER.warn("Server is in offline mode, but Dialog Auth offline support is disabled; all players will be disconnected (fail closed)");
            }
        }
        registerCompanionGate();
        registerAuthTasks(store);
        registerNetworkHandlers();
        CompletableFuture<Void> loaded = new CompletableFuture<>();
        service.initialize(() -> {
            try {
                store.load();
                loaded.complete(null);
            } catch (Exception e) {
                loaded.completeExceptionally(e);
            }
        });
        try {
            loaded.join();
        } catch (RuntimeException e) {
            service.close();
            throw new IllegalStateException("Could not initialize Dialog Auth", e);
        }
        if (config.resetApiEnabled()) {
            try {
                ResetCodeStore resetCodes = new ResetCodeStore(configDirectory.resolve("reset-codes.json"),
                        java.time.Duration.ofMinutes(config.resetCodeTtlMinutes()), java.time.Clock.systemUTC());
                resetCodes.load();
                ResetCommand.register(store, resetCodes);
                resetApiServer = new ResetApiServer(store, resetCodes, config.resetApiToken(), config.resetApiPort(),
                        voidRescueService);
                resetApiServer.start();
            } catch (Exception e) {
                service.close();
                throw new IllegalStateException("Could not initialize password reset API", e);
            }
        }
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (resetApiServer != null) resetApiServer.close();
            if (offlineMentionService != null) offlineMentionService.close();
            if (localReportService != null) localReportService.close();
            service.close();
        }, "dialogauth-shutdown"));
        LOGGER.info("Dialog Auth initialized: 2 workers, queue 32, timeout 120s; PBKDF2-HMAC-SHA256; online-mode={}",
                config.onlineMode());
    }

    private static void generateClientDistribution(DialogAuthConfig config) {
        if (!config.clientDistributionEnabled()) {
            LOGGER.info("Client distribution is disabled");
            return;
        }
        try {
            ClientDistribution.generateFromFabric(config);
        } catch (Exception e) {
            throw new IllegalStateException("Could not generate configured client distribution", e);
        }
    }

    private static void registerCompanionGate() {
        ServerConfigurationConnectionEvents.BEFORE_CONFIGURE.register((handler, server) -> {
            if (!companionRequired()) return;
            var profile = ((ServerConfigurationNetworkHandlerAccessorMixin) handler).dialogauth$getProfile();
            if (isMicrosoftProfile(profile)) return;
            CompanionGate.check(handler);
        });
    }

    private static void registerAuthTasks(AccountStore store) {
        ServerConfigurationConnectionEvents.CONFIGURE.register((handler, server) -> {
            var profile = ((ServerConfigurationNetworkHandlerAccessorMixin) handler).dialogauth$getProfile();
            var connection = ((ServerCommonNetworkHandlerAccessorMixin) handler).dialogauth$getConnection();
            try {
                boolean hasAccount = store.exists(profile.id(), profile.name(), true);
                boolean isMs = isMicrosoftProfile(profile);
                if (hasAccount && isMs) {
                    AccountStore.AccountInfo account = store.findAccount(profile.id(), profile.name(), true).orElseThrow();
                    if ("microsoft".equals(account.authMethod()) && !account.totpEnabled()) {
                        if (!store.markLogin(profile.id(), profile.name(), true)) {
                            throw new IllegalStateException("Account disappeared during login");
                        }
                        AuthEventLog.log(profile.name(), "login_success", AuthEventLog.remoteIp(connection), "microsoft");
                        LOGGER.info("Player {} passed per-account Microsoft authentication", profile.name());
                        return;
                    }
                    startAuthTask(profile, connection, handler,
                            "microsoft".equals(account.authMethod()) && account.totpEnabled());
                    return;
                }
                startAuthTask(profile, connection, handler, false);
            } catch (Exception e) {
                LOGGER.error("Could not prepare authentication for {}", profile.name(), e);
                handler.disconnect(Component.literal("Ошибка хранилища авторизации. Обратитесь к администратору."));
            }
        });
        ServerConfigurationConnectionEvents.DISCONNECT.register((handler, server) -> AUTH_TASKS.remove(handler));
    }

    private static void startAuthTask(com.mojang.authlib.GameProfile profile, net.minecraft.network.Connection connection,
                                      ServerConfigurationPacketListenerImpl handler, boolean totpOnly) {
        AuthTask task = new AuthTask(profile, connection, handler, totpOnly);
        AUTH_TASKS.put(handler, task);
        ((FabricServerConfigurationPacketListenerImpl) handler).addTask(task);
    }

    private static void registerNetworkHandlers() {
        ServerConfigurationNetworking.registerGlobalReceiver(DialogAuthPayloads.ClientHelloPayload.TYPE, (payload, context) -> {
            AuthTask task = authTask(context.packetListener());
            if (task != null) task.handleClientHello(payload);
        });
        ServerConfigurationNetworking.registerGlobalReceiver(DialogAuthPayloads.ClientEnableEncryptionPayload.TYPE, (payload, context) -> {
            AuthTask task = authTask(context.packetListener());
            if (task != null) task.handleClientEnableEncryption(payload);
        });
        ServerConfigurationNetworking.registerGlobalReceiver(DialogAuthPayloads.EncryptionReadyPayload.TYPE, (payload, context) -> {
            AuthTask task = authTask(context.packetListener());
            if (task != null) task.handleEncryptionReady(payload);
        });
        ServerConfigurationNetworking.registerGlobalReceiver(DialogAuthPayloads.ResponsePayload.TYPE, (payload, context) -> {
            AuthTask task = authTask(context.packetListener());
            if (task != null) task.handleEncryptedResponse(payload);
        });
    }

    public static AuthTask authTask(ServerConfigurationPacketListenerImpl handler) { return AUTH_TASKS.get(handler); }
    public static void completeAuthTask(ServerConfigurationPacketListenerImpl handler) { AUTH_TASKS.remove(handler); }
    public static AuthService service() {
        if (service == null) throw new IllegalStateException("Dialog Auth has not been initialized");
        return service;
    }
    public static boolean isOnlineMode() { return onlineMode; }
    public static boolean isMicrosoftAuthEnabled() { return microsoftAuth; }
    public static boolean isMicrosoftProfile(com.mojang.authlib.GameProfile profile) {
        return microsoftAuth && !UUIDUtil.createOfflinePlayerUUID(profile.name()).equals(profile.id());
    }
    public static boolean offlineEncryptionRequired() { return encryptedOffline; }
    public static boolean isCompanionAuthUi() { return companionAuthUi; }
    public static boolean companionRequired() { return encryptedOffline || companionAuthUi; }
    public static String clientDownloadUrl() { return clientDownloadUrl; }
    public static String serverId() { return serverId; }
    public static DialogAuthIdentity identity() {
        if (identity == null) throw new IllegalStateException("Dialog Auth server identity is not initialized");
        return identity;
    }
}
