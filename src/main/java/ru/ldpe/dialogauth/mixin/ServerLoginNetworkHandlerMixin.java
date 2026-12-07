package ru.ldpe.dialogauth.mixin;

import net.minecraft.network.Connection;
import net.minecraft.network.protocol.login.ServerboundHelloPacket;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.network.ServerLoginPacketListenerImpl;
import net.minecraft.network.chat.Component;
import net.minecraft.core.UUIDUtil;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import java.util.concurrent.CompletionException;
import ru.ldpe.dialogauth.AuthEventLog;
import ru.ldpe.dialogauth.DialogAuth;
import ru.ldpe.dialogauth.MicrosoftProfileVerifier;

@Mixin(ServerLoginPacketListenerImpl.class)
public abstract class ServerLoginNetworkHandlerMixin {
    @Shadow @Final private MinecraftServer server;
    @Shadow @Final private Connection connection;
    @Shadow private String requestedUsername;
    @Unique private boolean dialogauth$resolved;
    @Unique private boolean dialogauth$resolving;
    @Unique private boolean dialogauth$completed;

    @Shadow public abstract void disconnect(Component reason);
    @Shadow protected abstract void startClientVerification(com.mojang.authlib.GameProfile profile);

    @Inject(method = "handleHello", at = @At(value = "INVOKE", target = "Lnet/minecraft/server/MinecraftServer;usesAuthentication()Z"), cancellable = true)
    private void dialogauth$hybridLogin(ServerboundHelloPacket packet, CallbackInfo ci) {
        if (!DialogAuth.isMicrosoftAuthEnabled() || dialogauth$resolved || dialogauth$completed
                || connection.isMemoryConnection()) return;
        ci.cancel();
        if (dialogauth$resolving) return;
        dialogauth$resolving = true;
        MicrosoftProfileVerifier.lookup(packet.name(), packet.profileId()).whenComplete((decision, error) -> {
            var channel = ((ClientConnectionAccessorMixin) connection).dialogauth$getChannel();
            channel.eventLoop().execute(() -> {
                if (!channel.isActive() || dialogauth$completed) return;
                dialogauth$completed = true;
                String ip = AuthEventLog.remoteIp(connection);
                if (error != null) {
                    Throwable cause = error;
                    while (cause instanceof CompletionException && cause.getCause() != null) {
                        cause = cause.getCause();
                    }
                    String message = "Не удалось проверить Microsoft-аккаунт. Повторите подключение позже.";
                    String detail = "microsoft_profile_verification_failed";
                    if (cause instanceof MicrosoftProfileVerifier.LookupFailure failure) {
                        if (failure.reason() == MicrosoftProfileVerifier.FailureReason.RATE_LIMITED) {
                            message = "Сервис проверки Microsoft временно перегружен (HTTP 429). Повторите вход через несколько секунд.";
                            detail = "mojang_rate_limited";
                        } else if (failure.reason() == MicrosoftProfileVerifier.FailureReason.TEMPORARILY_UNAVAILABLE) {
                            message = "Сервис проверки Microsoft временно недоступен. Повторите подключение позже.";
                            detail = "mojang_temporarily_unavailable";
                        }
                    }
                    DialogAuth.LOGGER.warn("Mojang profile lookup failed for {} ({}): {}", packet.name(), ip, error.getMessage());
                    AuthEventLog.log(packet.name(), "login_failed", ip, detail);
                    disconnect(Component.literal(message));
                    return;
                }
                if (decision == MicrosoftProfileVerifier.Decision.ONLINE) {
                    dialogauth$resolved = true;
                    ((ServerLoginPacketListenerImpl) (Object) this).handleHello(packet);
                } else {
                    startClientVerification(UUIDUtil.createOfflineProfile(requestedUsername));
                }
            });
        });
    }
}
