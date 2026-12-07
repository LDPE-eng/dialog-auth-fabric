package ru.ldpe.dialogauth;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

public record DialogAuthConfig(boolean onlineMode, boolean allowOfflineMode, boolean requireEncryptedAuth,
                               String clientDownloadUrl, String clientKitPath,
                               String clientModpackManifestUrl, String clientModpackServers,
                               boolean microsoftAuth, String microsoftProfileUrl,
                               boolean resetApiEnabled, int resetApiPort, String resetApiToken,
                               int resetCodeTtlMinutes, boolean clientDistributionEnabled,
                               String authUi, String clientCompanionJar, List<String> clientRequiredMods,
                               List<String> clientOptionalMods, boolean clientAutoDetect,
                               List<String> clientAutoExcludeMods, List<String> clientForceRequiredMods,
                               Map<String, String> clientRegistryNamespaceOverrides, String serverId,
                               String modpackPrivateKey, String modpackPublicKey,
                               String mentionsWebhookUrl, String mentionsWebhookToken, String mentionsSiteUrl,
                               String reportsWebhookUrl) {
    private static final String DEFAULT_CONFIG = """
            # Dialog Auth offline-client support is disabled by default (fail closed).
            # WARNING: with online-mode=false and allow-offline-mode=true, Microsoft does not
            # verify usernames, unregistered names can be claimed, and dialog passwords travel
            # over the unencrypted Minecraft connection. Enable only if you accept these risks.
            allow-offline-mode=false
            # Require the companion mod and encrypted password responses in offline mode.
            require-encrypted-auth=true
            # Download link shown to players who join without the companion mod.
            # Leave empty to hide the link.
            client-download-url=
            # Directory where dialog-auth-client.zip is written at server starting.
            # Relative paths are resolved against the server directory.
            client-kit-path=client-kit
            # Optional public modpack sync settings. If both are set, the generated
            # dialog-auth-client.zip includes config/dialogauth/modpack.properties.
            client-modpack-manifest-url=
            client-modpack-servers=
            # Enable hybrid Microsoft/offline authentication. Microsoft-only sign-in is per-account.
            microsoft-auth=false
            microsoft-profile-url=https://api.mojang.com/users/profiles/minecraft/
            # Localhost API used by the password-reset website. Requires a long random token.
            reset-api-enabled=false
            reset-api-port=25578
            reset-api-token=
            reset-code-ttl-minutes=15
            # Optional offline @mention and local /report webhooks to gang-backend.
            mentions-webhook-url=
            mentions-webhook-token=
            mentions-site-url=
            reports-webhook-url=
            # Ready client distribution is opt-in until external files are configured.
            client-distribution-enabled=false
            auth-ui=vanilla
            client-companion-jar=
            client-required-mods=fabric-api,dialogauth-companion
            client-optional-mods=
            # Detect mods with custom entries in synchronized built-in registries after mod init.
            client-auto-detect=true
            client-auto-exclude-mods=
            client-force-required-mods=
            # Explicit namespace=mod-id mappings, for example: legacyns=actualmod
            client-registry-namespace-overrides=
            server-id=
            modpack-private-key=
            modpack-public-key=
            """;

    public String effectiveMentionsToken() {
        return !mentionsWebhookToken.isEmpty() ? mentionsWebhookToken : resetApiToken;
    }

    public static DialogAuthConfig load(Path serverProperties, Path configFile) throws IOException {
        boolean onlineMode = readBoolean(serverProperties, "online-mode", true);
        if (!Files.exists(configFile)) {
            Files.createDirectories(configFile.getParent());
            try {
                Files.writeString(configFile, DEFAULT_CONFIG, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            } catch (FileAlreadyExistsException ignored) {
                // Another server instance created the same safe default; read it below.
            }
        }
        DialogAuthConfig config = new DialogAuthConfig(onlineMode, readBoolean(configFile, "allow-offline-mode", false),
                readBoolean(configFile, "require-encrypted-auth", true),
                readString(configFile, "client-download-url", ""),
                readString(configFile, "client-kit-path", "client-kit"),
                readString(configFile, "client-modpack-manifest-url", ""),
                readString(configFile, "client-modpack-servers", ""),
                readBoolean(configFile, "microsoft-auth", false),
                readString(configFile, "microsoft-profile-url", "https://api.mojang.com/users/profiles/minecraft/"),
                readBoolean(configFile, "reset-api-enabled", false),
                readInt(configFile, "reset-api-port", 25578, 1, 65535),
                readString(configFile, "reset-api-token", ""),
                readInt(configFile, "reset-code-ttl-minutes", 15, 1, 1440),
                readBoolean(configFile, "client-distribution-enabled", false),
                readString(configFile, "auth-ui", "vanilla"),
                readString(configFile, "client-companion-jar", ""),
                readList(configFile, "client-required-mods", "fabric-api,dialogauth-companion"),
                readList(configFile, "client-optional-mods", ""),
                readBoolean(configFile, "client-auto-detect", true),
                readList(configFile, "client-auto-exclude-mods", ""),
                readList(configFile, "client-force-required-mods", ""),
                readNamespaceOverrides(configFile),
                readString(configFile, "server-id", ""),
                readString(configFile, "modpack-private-key", ""),
                readString(configFile, "modpack-public-key", ""),
                readString(configFile, "mentions-webhook-url", ""),
                readString(configFile, "mentions-webhook-token", ""),
                readString(configFile, "mentions-site-url", ""),
                readString(configFile, "reports-webhook-url", ""));
        config.validate();
        return config;
    }

    private static Properties properties(Path file) throws IOException {
        if (!Files.exists(file)) return new Properties();
        Properties properties = new Properties();
        try (InputStream input = Files.newInputStream(file)) {
            properties.load(input);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid properties file: " + file, e);
        }
        return properties;
    }

    private static boolean readBoolean(Path file, String key, boolean defaultValue) throws IOException {
        String value = properties(file).getProperty(key);
        if (value == null) return defaultValue;
        if (value.equalsIgnoreCase("true")) return true;
        if (value.equalsIgnoreCase("false")) return false;
        throw new IOException("Property " + key + " must be true or false in " + file);
    }

    private static String readString(Path file, String key, String defaultValue) throws IOException {
        String value = properties(file).getProperty(key);
        if (value == null) return defaultValue;
        return value.trim();
    }

    private void validate() throws IOException {
        if (!authUi.equals("vanilla") && !authUi.equals("companion")) {
            throw new IOException("auth-ui must be vanilla or companion");
        }
        for (String id : clientRequiredMods) validateModId(id);
        for (String id : clientOptionalMods) validateModId(id);
        for (String id : clientAutoExcludeMods) validateModId(id);
        for (String id : clientForceRequiredMods) validateModId(id);
        for (String id : clientRequiredMods) {
            if (clientOptionalMods.contains(id)) throw new IOException("Mod is both required and optional: " + id);
        }
        for (String id : clientForceRequiredMods) {
            if (clientOptionalMods.contains(id)) throw new IOException("Mod is both force-required and optional: " + id);
        }
        if (clientOptionalMods.contains("dialogauth-companion")) {
            throw new IOException("dialogauth-companion is always required");
        }
        for (Map.Entry<String, String> entry : clientRegistryNamespaceOverrides.entrySet()) {
            validateNamespace(entry.getKey());
            validateModId(entry.getValue());
        }
        if (!serverId.isEmpty() && !serverId.matches("[a-z0-9][a-z0-9._-]{0,63}")) {
            throw new IOException("server-id must be a stable lowercase identifier");
        }
        if (clientDistributionEnabled) {
            if (clientCompanionJar.isEmpty()) throw new IOException("client-companion-jar is required for client distribution");
            if (serverId.isEmpty()) throw new IOException("server-id is required for client distribution");
            if (clientKitPath.isEmpty()) throw new IOException("client-kit-path is required for client distribution");
            if (modpackPrivateKey.isEmpty() || modpackPublicKey.isEmpty()) {
                throw new IOException("modpack-private-key and modpack-public-key are required for client distribution");
            }
        }
    }

    private static void validateModId(String id) throws IOException {
        if (!id.matches("[a-z0-9][a-z0-9._-]*") || id.equals("dialogauth")) {
            throw new IOException("Invalid or server-only client mod id: " + id);
        }
    }

    private static void validateNamespace(String namespace) throws IOException {
        if (!namespace.matches("[a-z0-9._-]+") || namespace.equals("minecraft") || namespace.equals("brigadier")) {
            throw new IOException("Invalid or vanilla registry namespace override: " + namespace);
        }
    }

    private static List<String> readList(Path file, String key, String defaultValue) throws IOException {
        String value = readString(file, key, defaultValue);
        if (value.isEmpty()) return List.of();
        return List.of(value.split("\\s*,\\s*"));
    }

    private static Map<String, String> readNamespaceOverrides(Path file) throws IOException {
        String value = readString(file, "client-registry-namespace-overrides", "");
        if (value.isEmpty()) return Map.of();
        Map<String, String> mappings = new LinkedHashMap<>();
        for (String mapping : value.split("\\s*,\\s*")) {
            int separator = mapping.indexOf('=');
            if (separator <= 0 || separator != mapping.lastIndexOf('=') || separator == mapping.length() - 1) {
                throw new IOException("client-registry-namespace-overrides entries must use namespace=mod-id");
            }
            String namespace = mapping.substring(0, separator).trim();
            String modId = mapping.substring(separator + 1).trim();
            validateNamespace(namespace);
            validateModId(modId);
            if (mappings.putIfAbsent(namespace, modId) != null) {
                throw new IOException("Duplicate registry namespace override: " + namespace);
            }
        }
        return Map.copyOf(mappings);
    }

    private static int readInt(Path file, String key, int defaultValue, int minimum, int maximum) throws IOException {
        String value = readString(file, key, "");
        if (value.isEmpty()) return defaultValue;
        try {
            int parsed = Integer.parseInt(value);
            if (parsed < minimum || parsed > maximum) throw new IOException("Property " + key + " is out of range");
            return parsed;
        } catch (NumberFormatException e) {
            throw new IOException("Property " + key + " must be an integer", e);
        }
    }
}
