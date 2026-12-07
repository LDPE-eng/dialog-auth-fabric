package ru.ldpe.dialogauth;

import java.util.function.Consumer;
import net.fabricmc.fabric.api.networking.v1.ServerConfigurationNetworking;
import net.minecraft.network.chat.Component;
import net.minecraft.server.network.ServerConfigurationPacketListenerImpl;
import ru.ldpe.dialogauth.mixin.ServerCommonNetworkHandlerAccessorMixin;
import ru.ldpe.dialogauth.mixin.ServerConfigurationNetworkHandlerAccessorMixin;

final class CompanionGate {
    private CompanionGate() {}

    static void check(ServerConfigurationPacketListenerImpl handler) {
        boolean companionPresent = ServerConfigurationNetworking.canSend(handler, DialogAuthPayloads.ChallengePayload.TYPE);
        DialogAuth.LOGGER.debug("Running early companion gate: companionPresent={}", companionPresent);
        if (!companionPresent) {
            var profile = ((ServerConfigurationNetworkHandlerAccessorMixin) handler).dialogauth$getProfile();
            var connection = ((ServerCommonNetworkHandlerAccessorMixin) handler).dialogauth$getConnection();
            AuthEventLog.log(profile.name(), "rejected_no_companion", AuthEventLog.remoteIp(connection), "early_gate");
        }
        run(companionPresent, DialogAuth.clientDownloadUrl(), handler::disconnect);
    }

    static void run(boolean companionPresent, String downloadUrl, Consumer<Component> disconnect) {
        if (!companionPresent) disconnect.accept(missingCompanionMessage(downloadUrl));
    }

    static Component missingCompanionMessage(String downloadUrl) {
        String message = "Для входа на этот сервер нужен Dialog Auth Companion.";
        if (downloadUrl != null && !downloadUrl.isBlank()) message += "\nСкачать клиентский мод: " + downloadUrl.trim();
        return Component.literal(message + "\nПосле установки перезапустите игру.");
    }
}
