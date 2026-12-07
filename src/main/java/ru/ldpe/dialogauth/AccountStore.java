package ru.ldpe.dialogauth;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BooleanSupplier;

public final class AccountStore implements AuthBackend {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private final Path file;
    private volatile Map<UUID, AccountRecord> accounts = Map.of();

    public AccountStore(Path file) {
        this.file = file.toAbsolutePath();
    }

    public record AccountInfo(UUID uuid, String username, String authMethod, boolean totpEnabled,
                              String createdAt, String lastLogin, String skinProvider, String skinTarget,
                              String skinVariant) {}

    public synchronized void load() throws IOException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) return;
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Not a regular account file");
        try {
            AccountData data = GSON.fromJson(Files.readString(file, StandardCharsets.UTF_8), AccountData.class);
            if (data == null || data.formatVersion != 1 || data.accounts == null) {
                throw new IOException("Invalid account store format");
            }
            Map<UUID, AccountRecord> loaded = new HashMap<>();
            for (var entry : data.accounts.entrySet()) {
                UUID uuid = UUID.fromString(entry.getKey());
                AccountRecord record = entry.getValue();
                if (record == null || record.username == null || record.salt == null || record.hash == null
                        || record.iterations < 100000 || record.iterations > 1000000
                        || Base64.getDecoder().decode(record.salt).length != 16
                        || Base64.getDecoder().decode(record.hash).length != 32) {
                    throw new IOException("Invalid account record for " + uuid);
                }
                if (!record.authMethod.equals("password") && !record.authMethod.equals("microsoft")) {
                    throw new IOException("Invalid auth method for " + uuid);
                }
                if (record.totpSecret != null) TotpVerifier.normalizeSecret(record.totpSecret);
                validateSkin(record.skinProvider, record.skinTarget, record.skinVariant);
                loaded.put(uuid, record);
            }
            restrict(file);
            accounts = Map.copyOf(loaded);
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Invalid account store", e);
        }
    }

    @Override
    public boolean exists(UUID uuid) {
        return accounts.containsKey(uuid);
    }

    @Override
    public boolean exists(UUID uuid, String username, boolean offlineMode) {
        return exists(uuid) || offlineMode && hasUsername(username);
    }

    @Override
    public void register(UUID uuid, String username, char[] password, BooleanSupplier active)
            throws IOException, GeneralSecurityException {
        register(uuid, username, password, false, active);
    }

    @Override
    public void register(UUID uuid, String username, char[] password, boolean offlineMode,
                         BooleanSupplier active) throws IOException, GeneralSecurityException {
        if (exists(uuid, username, offlineMode)) throw new IllegalStateException("Account already registered");
        var encoded = PasswordHasher.hash(password);
        String now = Instant.now().toString();
        AccountRecord record = new AccountRecord(username, encoded.saltBase64(), encoded.hashBase64(),
                encoded.iterations(), now, now, null, null, null, null, null);
        synchronized (this) {
            if (!active.getAsBoolean()) return;
            if (exists(uuid, username, offlineMode)) throw new IllegalStateException("Account already registered");
            commit(uuid, record);
        }
    }

    @Override
    public boolean verify(UUID uuid, String username, char[] password, BooleanSupplier active)
            throws IOException, GeneralSecurityException {
        return verify(uuid, username, password, false, active);
    }

    @Override
    public boolean verify(UUID uuid, String username, char[] password, boolean offlineMode,
                          BooleanSupplier active) throws IOException, GeneralSecurityException {
        var match = findRecord(uuid, username, offlineMode);
        if (match == null || !matches(match.getValue(), password)) return false;
        synchronized (this) {
            if (!active.getAsBoolean()) return false;
            AccountRecord record = match.getValue();
            String storedUsername = match.getKey().equals(uuid) ? username : record.username;
            commit(match.getKey(), record.withLogin(storedUsername, Instant.now().toString()));
        }
        return true;
    }

    public boolean checkPassword(UUID uuid, String username, char[] password, boolean offlineMode)
            throws IOException, GeneralSecurityException {
        var match = findRecord(uuid, username, offlineMode);
        return match != null && matches(match.getValue(), password);
    }

    public boolean verifyTotp(UUID uuid, String username, String code, boolean offlineMode) throws IOException {
        var match = findRecord(uuid, username, offlineMode);
        return match != null && match.getValue().totpSecret != null
                && TotpVerifier.verify(match.getValue().totpSecret, code);
    }

    String totpSecret(UUID uuid, String username, boolean offlineMode) throws IOException {
        var match = findRecord(uuid, username, offlineMode);
        return match == null ? null : match.getValue().totpSecret;
    }

    public synchronized boolean markLogin(UUID uuid, String username, boolean offlineMode) throws IOException {
        var match = findRecord(uuid, username, offlineMode);
        if (match == null) return false;
        String storedUsername = match.getKey().equals(uuid) ? username : match.getValue().username;
        commit(match.getKey(), match.getValue().withLogin(storedUsername, Instant.now().toString()));
        return true;
    }

    public Optional<AccountInfo> findAccount(String username) throws IOException {
        var match = findByUsername(username);
        return match == null ? Optional.empty() : Optional.of(info(match.getKey(), match.getValue()));
    }

    public Optional<AccountInfo> findAccount(UUID uuid, String username, boolean offlineMode) throws IOException {
        var match = findRecord(uuid, username, offlineMode);
        return match == null ? Optional.empty() : Optional.of(info(match.getKey(), match.getValue()));
    }

    public java.util.Optional<UUID> findUuidByUsername(String username) throws IOException {
        var match = findByUsername(username);
        return match == null ? java.util.Optional.empty() : java.util.Optional.of(match.getKey());
    }

    public synchronized boolean resetPassword(UUID uuid, char[] password) throws IOException, GeneralSecurityException {
        AccountRecord record = accounts.get(uuid);
        if (record == null) return false;
        var encoded = PasswordHasher.hash(password);
        commit(uuid, record.withPassword(encoded));
        return true;
    }

    public synchronized boolean changePassword(UUID uuid, String username, char[] currentPassword, char[] newPassword)
            throws IOException, GeneralSecurityException {
        AccountRecord record = accounts.get(uuid);
        if (record == null || newPassword.length < 8 || newPassword.length > 128 || !matches(record, currentPassword)) {
            return false;
        }
        commit(uuid, record.withPassword(PasswordHasher.hash(newPassword)));
        return true;
    }

    public synchronized AccountInfo updateAuthSettings(UUID uuid, String authMethod, Boolean totpEnabled,
                                                       String totpSecret, boolean clearTotp) throws IOException {
        AccountRecord record = accounts.get(uuid);
        if (record == null) throw new IllegalArgumentException("account_not_found");
        String updatedMethod = authMethod == null ? record.authMethod : authMethod;
        if (!updatedMethod.equals("password") && !updatedMethod.equals("microsoft")) {
            throw new IllegalArgumentException("invalid_auth_method");
        }
        String updatedSecret = record.totpSecret;
        if (clearTotp || Boolean.FALSE.equals(totpEnabled)) {
            updatedSecret = null;
        } else if (totpSecret != null) {
            updatedSecret = totpSecret.isBlank() ? null : TotpVerifier.normalizeSecret(totpSecret);
        }
        if (Boolean.TRUE.equals(totpEnabled) && updatedSecret == null) {
            throw new IllegalArgumentException("totp_secret_required");
        }
        AccountRecord updated = record.withAuth(updatedMethod, updatedSecret);
        commit(uuid, updated);
        return info(uuid, updated);
    }

    public synchronized AccountInfo updateSkin(UUID uuid, String provider, String target, String variant)
            throws IOException {
        AccountRecord record = accounts.get(uuid);
        if (record == null) throw new IllegalArgumentException("account_not_found");
        String normalizedVariant = variant == null || variant.isBlank() ? "classic" : variant;
        String normalizedTarget = target == null ? "" : target;
        validateSkin(provider, normalizedTarget, normalizedVariant);
        AccountRecord updated = record.withSkin(provider, normalizedTarget, normalizedVariant);
        commit(uuid, updated);
        return info(uuid, updated);
    }

    public static void validateSkin(String provider, String target, String variant) {
        if (provider == null || target == null || variant == null) throw new IllegalArgumentException("invalid_skin");
        if (!variant.equals("classic") && !variant.equals("slim")) throw new IllegalArgumentException("invalid_skin_variant");
        switch (provider) {
            case "default" -> {
                if (!target.isEmpty()) throw new IllegalArgumentException("invalid_skin_target");
            }
            case "mojang", "ely.by" -> {
                if (!target.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("invalid_skin_target");
            }
            case "web" -> {
                if (target.length() > 2048 || !target.startsWith("https://") || target.matches(".*[\\s\"'].*")) {
                    throw new IllegalArgumentException("invalid_skin_target");
                }
                try {
                    URI uri = URI.create(target);
                    if (!"https".equals(uri.getScheme()) || uri.getHost() == null) {
                        throw new IllegalArgumentException("invalid_skin_target");
                    }
                } catch (IllegalArgumentException e) {
                    throw new IllegalArgumentException("invalid_skin_target", e);
                }
            }
            default -> throw new IllegalArgumentException("invalid_skin_provider");
        }
    }

    private static boolean matches(AccountRecord record, char[] password) throws GeneralSecurityException {
        return PasswordHasher.verify(password,
                new PasswordHasher.EncodedPassword(record.salt, record.hash, record.iterations));
    }

    private boolean hasUsername(String username) {
        String canonical = canonical(username);
        return accounts.values().stream().anyMatch(record -> canonical(record.username).equals(canonical));
    }

    private Map.Entry<UUID, AccountRecord> findRecord(UUID uuid, String username, boolean offlineMode) throws IOException {
        AccountRecord direct = accounts.get(uuid);
        if (direct != null) return Map.entry(uuid, direct);
        return offlineMode ? findByUsername(username) : null;
    }

    private Map.Entry<UUID, AccountRecord> findByUsername(String username) throws IOException {
        String canonical = canonical(username);
        Map.Entry<UUID, AccountRecord> match = null;
        for (var entry : accounts.entrySet()) {
            if (!canonical(entry.getValue().username).equals(canonical)) continue;
            if (match != null) throw new IOException("Ambiguous duplicate account name: " + username);
            match = entry;
        }
        return match;
    }

    private static String canonical(String username) {
        return username.toLowerCase(Locale.ROOT);
    }

    private static AccountInfo info(UUID uuid, AccountRecord record) {
        return new AccountInfo(uuid, record.username, record.authMethod, record.totpSecret != null,
                record.createdAt, record.lastLogin, record.skinProvider, record.skinTarget, record.skinVariant);
    }

    private void commit(UUID uuid, AccountRecord record) throws IOException {
        Map<UUID, AccountRecord> updated = new HashMap<>(accounts);
        updated.put(uuid, record);
        Map<String, AccountRecord> serialized = new HashMap<>();
        updated.forEach((id, value) -> serialized.put(id.toString(), value));
        Files.createDirectories(file.getParent());
        Path temporary = Files.createTempFile(file.getParent(), "accounts-", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            byte[] json = GSON.toJson(new AccountData(1, serialized)).getBytes(StandardCharsets.UTF_8);
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(json);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            accounts = Map.copyOf(updated);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static void restrict(Path path) throws IOException {
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
    }

    private record AccountData(int formatVersion, Map<String, AccountRecord> accounts) {}

    private record AccountRecord(String username, String salt, String hash, int iterations,
                                 String createdAt, String lastLogin, String authMethod, String totpSecret,
                                 String skinProvider, String skinTarget, String skinVariant) {
        private AccountRecord {
            authMethod = authMethod == null || authMethod.isBlank() ? "password" : authMethod;
            totpSecret = totpSecret == null || totpSecret.isBlank() ? null : totpSecret;
            skinProvider = skinProvider == null || skinProvider.isBlank() ? "default" : skinProvider;
            skinTarget = skinTarget == null ? "" : skinTarget;
            skinVariant = skinVariant == null || skinVariant.isBlank() ? "classic" : skinVariant;
        }

        private AccountRecord withLogin(String newUsername, String newLastLogin) {
            return new AccountRecord(newUsername, salt, hash, iterations, createdAt, newLastLogin,
                    authMethod, totpSecret, skinProvider, skinTarget, skinVariant);
        }

        private AccountRecord withPassword(PasswordHasher.EncodedPassword encoded) {
            return new AccountRecord(username, encoded.saltBase64(), encoded.hashBase64(), encoded.iterations(),
                    createdAt, lastLogin, authMethod, totpSecret, skinProvider, skinTarget, skinVariant);
        }

        private AccountRecord withAuth(String newAuthMethod, String newTotpSecret) {
            return new AccountRecord(username, salt, hash, iterations, createdAt, lastLogin,
                    newAuthMethod, newTotpSecret, skinProvider, skinTarget, skinVariant);
        }

        private AccountRecord withSkin(String newProvider, String newTarget, String newVariant) {
            return new AccountRecord(username, salt, hash, iterations, createdAt, lastLogin,
                    authMethod, totpSecret, newProvider, newTarget, newVariant);
        }
    }
}
