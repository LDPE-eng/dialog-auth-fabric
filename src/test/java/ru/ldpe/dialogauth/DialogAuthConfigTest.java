package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DialogAuthConfigTest {
    @TempDir Path directory;

    @Test void defaultsToOnlineAndCreatesFailClosedConfigWithWarning() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config/dialogauth/config.properties");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertTrue(loaded.onlineMode());
        assertFalse(loaded.allowOfflineMode());
        String text = Files.readString(config);
        assertTrue(text.contains("allow-offline-mode=false"));
        assertTrue(text.contains("unencrypted Minecraft connection"));
        assertTrue(DialogAuthConfig.load(server, config).onlineMode());
    }

    @Test void readsServerOnlineModeAndExplicitOfflineOptIn() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        Files.writeString(server, "online-mode=false\n");
        Files.writeString(config, "allow-offline-mode=true\n");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertFalse(loaded.onlineMode());
        assertTrue(loaded.allowOfflineMode());
    }

    @Test void missingModeUsesSafeDefaultsAndInvalidBooleanIsRejected() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        Files.writeString(server, "server-port=25565\n");
        Files.writeString(config, "allow-offline-mode=false\n");
        assertTrue(DialogAuthConfig.load(server, config).onlineMode());
        Files.writeString(config, "allow-offline-mode=yes\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(server, config));
    }

    @Test void clientKitAndModpackDefaultsAreSafeAndWrittenToNewConfig() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config/dialogauth/config.properties");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertEquals("", loaded.clientDownloadUrl());
        assertEquals("client-kit", loaded.clientKitPath());
        assertEquals("", loaded.clientModpackManifestUrl());
        assertEquals("", loaded.clientModpackServers());
        String text = Files.readString(config);
        assertTrue(text.contains("client-download-url="));
        assertTrue(text.contains("client-kit-path=client-kit"));
        assertTrue(text.contains("client-modpack-manifest-url="));
        assertTrue(text.contains("client-modpack-servers="));
    }

    @Test void readsClientKitAndDownloadUrlValuesWithTrimming() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        Files.writeString(config, "client-download-url= https://example.com/client.zip \n"
                + "client-kit-path= /srv/dialog-auth-client \n");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertEquals("https://example.com/client.zip", loaded.clientDownloadUrl());
        assertEquals("/srv/dialog-auth-client", loaded.clientKitPath());
    }

    @Test void readsModpackSyncValuesWithTrimming() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        Files.writeString(config, "client-modpack-manifest-url= https://example.com/manifest.json \n"
                + "client-modpack-servers= play.example.com, 192.0.2.1 \n");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertEquals("https://example.com/manifest.json", loaded.clientModpackManifestUrl());
        assertEquals("play.example.com, 192.0.2.1", loaded.clientModpackServers());
    }

    @Test void distributionDefaultsAreSafeAndUiDefaultsToVanilla() throws Exception {
        DialogAuthConfig loaded = DialogAuthConfig.load(directory.resolve("server.properties"), directory.resolve("config.properties"));
        assertFalse(loaded.clientDistributionEnabled());
        assertEquals("vanilla", loaded.authUi());
        assertEquals(java.util.List.of("fabric-api", "dialogauth-companion"), loaded.clientRequiredMods());
        assertTrue(loaded.clientOptionalMods().isEmpty());
        assertEquals("", loaded.serverId());
    }

    @Test void companionUiDoesNotChangeDistributionOrEncryptionDefaults() throws Exception {
        Path config = directory.resolve("config.properties");
        Files.writeString(config, "auth-ui=companion\n");
        DialogAuthConfig loaded = DialogAuthConfig.load(directory.resolve("server.properties"), config);
        assertEquals("companion", loaded.authUi());
        assertFalse(loaded.clientDistributionEnabled());
        assertTrue(loaded.requireEncryptedAuth());
    }

    @Test void enabledDistributionRequiresExplicitCompanionServerIdAndSigningKeys() throws Exception {
        Path config = directory.resolve("config.properties");
        Files.writeString(config, "client-distribution-enabled=true\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "client-distribution-enabled=true\nclient-companion-jar=/srv/companion.jar\nserver-id=gang\n"
                + "client-modpack-manifest-url=https://example.com/manifest.json\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "client-distribution-enabled=true\nclient-companion-jar=/srv/companion.jar\nserver-id=gang\n"
                + "client-modpack-manifest-url=https://example.com/manifest.json\nmodpack-private-key=/srv/private.key\nmodpack-public-key=/srv/public.key\n");
        DialogAuthConfig loaded = DialogAuthConfig.load(directory.resolve("server.properties"), config);
        assertTrue(loaded.clientDistributionEnabled());
        assertEquals("gang", loaded.serverId());
    }

    @Test void rejectsUnsafeUiModOverlapAndServerModInClientAllowlist() throws Exception {
        Path config = directory.resolve("config.properties");
        Files.writeString(config, "auth-ui=web\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "client-required-mods=dialogauth\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "client-required-mods=voicechat\nclient-optional-mods=voicechat\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "client-force-required-mods=voicechat\nclient-optional-mods=voicechat\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
        Files.writeString(config, "server-id=../../bad\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(directory.resolve("server.properties"), config));
    }

    @Test void autoDetectionDefaultsAndNewOptionsAreWrittenAndRead() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        DialogAuthConfig defaults = DialogAuthConfig.load(server, config);
        assertTrue(defaults.clientAutoDetect());
        assertTrue(defaults.clientAutoExcludeMods().isEmpty());
        assertTrue(defaults.clientForceRequiredMods().isEmpty());
        assertTrue(defaults.clientRegistryNamespaceOverrides().isEmpty());
        String text = Files.readString(config);
        assertTrue(text.contains("client-auto-detect=true"));
        assertTrue(text.contains("client-auto-exclude-mods="));
        assertTrue(text.contains("client-force-required-mods="));
        assertTrue(text.contains("client-registry-namespace-overrides="));

        Files.writeString(config, "client-auto-detect=false\nclient-auto-exclude-mods=visuals, serverutils\n"
                + "client-force-required-mods=contentmod\n"
                + "client-registry-namespace-overrides=legacyns=actualmod, otherns=othermod\n");
        DialogAuthConfig loaded = DialogAuthConfig.load(server, config);
        assertFalse(loaded.clientAutoDetect());
        assertEquals(List.of("visuals", "serverutils"), loaded.clientAutoExcludeMods());
        assertEquals(List.of("contentmod"), loaded.clientForceRequiredMods());
        assertEquals("actualmod", loaded.clientRegistryNamespaceOverrides().get("legacyns"));
        assertEquals("othermod", loaded.clientRegistryNamespaceOverrides().get("otherns"));
    }

    @Test void rejectsInvalidNamespaceOverridesAndOptionalCompanion() throws Exception {
        Path server = directory.resolve("server.properties");
        Path config = directory.resolve("config.properties");
        for (String value : List.of("missing-separator", "=mod", "ns=", "Upper=mod", "minecraft=mod",
                "ns=dialogauth", "ns=mod,ns=other")) {
            Files.writeString(config, "client-registry-namespace-overrides=" + value + "\n");
            assertThrows(IOException.class, () -> DialogAuthConfig.load(server, config), value);
        }
        Files.writeString(config, "client-optional-mods=dialogauth-companion\n");
        assertThrows(IOException.class, () -> DialogAuthConfig.load(server, config));
    }
}
