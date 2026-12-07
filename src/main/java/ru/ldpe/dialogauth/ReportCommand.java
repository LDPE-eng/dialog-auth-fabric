package ru.ldpe.dialogauth;

import static com.mojang.brigadier.arguments.StringArgumentType.greedyString;
import static com.mojang.brigadier.arguments.StringArgumentType.word;
import static net.minecraft.commands.Commands.argument;
import static net.minecraft.commands.Commands.literal;

import java.util.Locale;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.minecraft.ChatFormatting;
import net.minecraft.commands.SharedSuggestionProvider;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.permissions.Permissions;

public final class ReportCommand {
    private ReportCommand() {}

    public static void register(AccountStore accounts, LocalReportService reportService) {
        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) ->
                dispatcher.register(literal("report")
                        .then(argument("target", word())
                                .suggests((ctx, builder) -> SharedSuggestionProvider.suggest(
                                        ctx.getSource().getOnlinePlayerNames(), builder))
                                .then(argument("reason", greedyString()).executes(context -> {
                                    var source = context.getSource();
                                    ServerPlayer reporter = source.getPlayer();
                                    if (reporter == null) {
                                        source.sendFailure(Component.literal("Команда /report доступна только игрокам."));
                                        return 0;
                                    }

                                    String reporterName = reporter.getGameProfile().name();
                                    String rawTarget = context.getArgument("target", String.class).trim();
                                    String reason = context.getArgument("reason", String.class).trim();

                                    String canonicalTarget = rawTarget;
                                    try {
                                        var known = accounts.findAccount(rawTarget);
                                        if (known.isPresent()) {
                                            canonicalTarget = known.get().username();
                                        }
                                    } catch (Exception ignored) {}

                                    var server = source.getServer();
                                    ServerPlayer targetOnline = server.getPlayerList().getPlayerByName(canonicalTarget);
                                    String locationInfo = formatLocation(reporter, targetOnline);

                                    String finalTarget = canonicalTarget;
                                    reportService.submitReport(reporterName, finalTarget, reason, locationInfo)
                                            .thenAccept(result -> server.execute(() -> {
                                                ServerPlayer onlineReporter = server.getPlayerList().getPlayer(reporter.getUUID());
                                                if (!result.ok()) {
                                                    if (onlineReporter != null) {
                                                        onlineReporter.sendSystemMessage(Component.literal("[GANG] " + result.message())
                                                                .withStyle(ChatFormatting.RED));
                                                    }
                                                    return;
                                                }
                                                String idTag = result.reportId() > 0 ? " #" + result.reportId() : "";
                                                if (onlineReporter != null) {
                                                    onlineReporter.sendSystemMessage(Component.literal(
                                                            "[GANG] Жалоба" + idTag + " на " + finalTarget
                                                                    + " отправлена локальному администратору.")
                                                            .withStyle(ChatFormatting.GREEN));
                                                }
                                                Component adminAlert = Component.literal(
                                                        "[Жалоба" + idTag + "] " + reporterName + " -> " + finalTarget
                                                                + ": " + reason + " (подробности в /admin)")
                                                        .withStyle(ChatFormatting.RED);
                                                for (ServerPlayer player : server.getPlayerList().getPlayers()) {
                                                    if (player.permissions().hasPermission(Permissions.COMMANDS_MODERATOR)) {
                                                        player.sendSystemMessage(adminAlert);
                                                    }
                                                }
                                            }));

                                    return 1;
                                })))));
    }

    private static String formatLocation(ServerPlayer reporter, ServerPlayer targetOnline) {
        String reporterLoc = String.format(Locale.ROOT, "%s (%.0f, %.0f, %.0f)",
                reporter.level().dimension().identifier(), reporter.getX(), reporter.getY(), reporter.getZ());
        if (targetOnline != null) {
            return String.format(Locale.ROOT, "Отправитель: %s | Цель: %s (%.0f, %.0f, %.0f)",
                    reporterLoc,
                    targetOnline.level().dimension().identifier(),
                    targetOnline.getX(), targetOnline.getY(), targetOnline.getZ());
        }
        return "Отправитель: " + reporterLoc + " | Цель: офлайн";
    }
}
