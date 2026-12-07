package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AccountStoreTest {
    @TempDir Path directory;
    final UUID uuid = UUID.randomUUID();

    @Test void registerReloadVerifyAndRenamePreserveFormatAndUuid() throws Exception {
        Path file = directory.resolve("accounts.json");
        AccountStore store = new AccountStore(file);
        store.load();
        assertFalse(store.exists(uuid));
        store.register(uuid, "Alice", "secret123".toCharArray(), () -> true);
        var root = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
        assertEquals(1, root.get("formatVersion").getAsInt());
        var account = root.getAsJsonObject("accounts").getAsJsonObject(uuid.toString());
        assertEquals(210000, account.get("iterations").getAsInt());
        assertEquals("Alice", account.get("username").getAsString());
        assertNotNull(account.get("createdAt"));
        assertNotNull(account.get("lastLogin"));
        assertFalse(Files.readString(file).contains("secret123"));
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(file));
        AccountStore reloaded = new AccountStore(file);
        reloaded.load();
        assertFalse(reloaded.verify(uuid, "Alice", "incorrect".toCharArray(), () -> true));
        assertTrue(reloaded.verify(uuid, "Renamed", "secret123".toCharArray(), () -> true));
        assertTrue(Files.readString(file).contains("Renamed"));
        assertThrows(IllegalStateException.class,
                () -> reloaded.register(uuid, "Alice", "secret123".toCharArray(), () -> true));
        try (var files = Files.list(directory)) { assertEquals(1, files.count()); }
    }

    @Test void loadOriginalJsonLayout() throws Exception {
        var encoded = PasswordHasher.hash("password".toCharArray());
        Path file = directory.resolve("accounts.json");
        Files.writeString(file, """
                {"formatVersion":1,"accounts":{"%s":{"username":"Original","salt":"%s",
                "hash":"%s","iterations":210000,"createdAt":"2025-01-01T00:00:00Z","lastLogin":"2025-01-01T00:00:00Z"}}}
                """.formatted(uuid, encoded.saltBase64(), encoded.hashBase64()));
        AccountStore store = new AccountStore(file);
        store.load();
        AccountStore.AccountInfo legacy = store.findAccount("Original").orElseThrow();
        assertEquals("password", legacy.authMethod());
        assertFalse(legacy.totpEnabled());
        assertEquals("default", legacy.skinProvider());
        assertEquals("", legacy.skinTarget());
        assertEquals("classic", legacy.skinVariant());
        assertTrue(store.verify(uuid, "Original", "password".toCharArray(), () -> true));
    }

    @Test void optionalAuthAndSkinFieldsSurviveReloadAndPasswordChanges() throws Exception {
        Path file = directory.resolve("accounts.json");
        AccountStore store = new AccountStore(file);
        store.register(uuid, "Alice", "secret123".toCharArray(), () -> true);
        String secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        AccountStore.AccountInfo configured = store.updateAuthSettings(uuid, "microsoft", true, secret, false);
        assertTrue(configured.totpEnabled());
        store.updateSkin(uuid, "ely.by", "Alice_1", "slim");
        assertTrue(store.resetPassword(uuid, "new-secret".toCharArray()));

        AccountStore reloaded = new AccountStore(file);
        reloaded.load();
        AccountStore.AccountInfo account = reloaded.findAccount(uuid, "Alice", false).orElseThrow();
        assertEquals("microsoft", account.authMethod());
        assertTrue(account.totpEnabled());
        assertEquals("ely.by", account.skinProvider());
        assertEquals("Alice_1", account.skinTarget());
        assertEquals("slim", account.skinVariant());
        assertTrue(reloaded.checkPassword(uuid, "Alice", "new-secret".toCharArray(), false));
        assertFalse(reloaded.checkPassword(uuid, "Alice", "secret123".toCharArray(), false));
        assertTrue(reloaded.verifyTotp(uuid, "Alice",
                TotpVerifier.generateCode(secret, java.time.Instant.now()), false));
        reloaded.updateAuthSettings(uuid, null, false, null, false);
        assertFalse(reloaded.findAccount("Alice").orElseThrow().totpEnabled());
        assertThrows(IllegalArgumentException.class,
                () -> reloaded.updateAuthSettings(uuid, null, true, null, false));
    }

    @Test void skinValidationRejectsMalformedAndInjectableValues() {
        assertThrows(IllegalArgumentException.class, () -> AccountStore.validateSkin("mojang", "bad name", "classic"));
        assertThrows(IllegalArgumentException.class, () -> AccountStore.validateSkin("default", "Notch", "classic"));
        assertThrows(IllegalArgumentException.class,
                () -> AccountStore.validateSkin("web", "http://example.com/skin.png", "classic"));
        assertThrows(IllegalArgumentException.class,
                () -> AccountStore.validateSkin("web", "https://example.com/skin.png;stop", "wide"));
        AccountStore.validateSkin("web", "https://example.com/skin.png", "slim");
    }

    @Test void cancelledRegistrationDoesNotPersist() throws Exception {
        AccountStore store = new AccountStore(directory.resolve("accounts.json"));
        store.register(uuid, "Alice", "secret123".toCharArray(), () -> false);
        assertFalse(store.exists(uuid));
        assertFalse(Files.exists(directory.resolve("accounts.json")));
    }

    @Test void failedAtomicMoveRollsBackMemoryAndRemovesTemporary() throws Exception {
        Path target = directory.resolve("accounts.json");
        Files.createDirectory(target);
        Files.writeString(target.resolve("block"), "nonempty");
        AccountStore store = new AccountStore(target);
        assertThrows(IOException.class, () -> store.register(uuid, "Alice", "secret123".toCharArray(), () -> true));
        assertFalse(store.exists(uuid));
        try (var paths = Files.list(directory)) { assertEquals(1, paths.count()); }
    }

    @Test void rejectsMalformedAndUnsupportedStores() throws Exception {
        Path file = directory.resolve("accounts.json");
        for (String json : new String[]{"null", "{", "{}", "{\"formatVersion\":2,\"accounts\":{}}",
                "{\"formatVersion\":1,\"accounts\":{\"not-uuid\":{}}}"}) {
            Files.writeString(file, json);
            assertThrows(IOException.class, () -> new AccountStore(file).load(), json);
        }
    }

    @Test void hashesHaveIndependentSaltsAndRejectWrongPassword() throws Exception {
        var first = PasswordHasher.hash("password".toCharArray());
        var second = PasswordHasher.hash("password".toCharArray());
        assertNotEquals(first.saltBase64(), second.saltBase64());
        assertTrue(PasswordHasher.verify("password".toCharArray(), first));
        assertFalse(PasswordHasher.verify("passw0rd".toCharArray(), first));
    }
}
