package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

@Timeout(30)
class BridgeApiTest {
    private static final String TOKEN = "bridge-test-token-that-is-longer-than-thirty-two-characters";
    private static final String TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    @TempDir Path directory;

    @Test void profileBridgeSupportsTotpPasswordsSkinsAndEvents() throws Exception {
        AuthEventLog.clear();
        AccountStore accounts = new AccountStore(directory.resolve("accounts.json"));
        UUID uuid = UUID.randomUUID();
        accounts.register(uuid, "Alice", "old-password".toCharArray(), () -> true);
        ResetCodeStore codes = new ResetCodeStore(directory.resolve("reset-codes.json"), Duration.ofMinutes(15),
                Clock.systemUTC());
        try (ResetApiServer api = new ResetApiServer(accounts, codes, TOKEN, 0)) {
            api.start();
            HttpClient client = HttpClient.newHttpClient();

            JsonObject wrong = request(client, api, "POST", "/bridge/verify-login",
                    "{\"username\":\"Alice\",\"password\":\"wrong-password\"}", TOKEN);
            assertEquals("invalid_credentials", wrong.get("error").getAsString());
            JsonObject login = request(client, api, "POST", "/bridge/verify-login",
                    "{\"username\":\"Alice\",\"password\":\"old-password\"}", TOKEN);
            assertTrue(login.get("ok").getAsBoolean());
            assertEquals(uuid.toString(), login.get("uuid").getAsString());
            assertEquals("password", login.get("authMethod").getAsString());
            assertEquals("default", login.get("skinProvider").getAsString());

            JsonObject settings = request(client, api, "POST", "/bridge/player/Alice/auth-settings",
                    "{\"authMethod\":\"microsoft\",\"totpEnabled\":true,\"totpSecret\":\"" + TOTP_SECRET + "\"}", TOKEN);
            assertTrue(settings.get("ok").getAsBoolean());
            assertEquals("microsoft", settings.get("authMethod").getAsString());
            assertTrue(settings.get("totpEnabled").getAsBoolean());
            JsonObject required = request(client, api, "POST", "/bridge/verify-login",
                    "{\"username\":\"Alice\",\"password\":\"old-password\"}", TOKEN);
            assertEquals("totp_required", required.get("error").getAsString());
            assertTrue(required.get("totpRequired").getAsBoolean());
            String code = TotpVerifier.generateCode(TOTP_SECRET, Instant.now());
            String wrongCode = String.format("%06d", (Integer.parseInt(code) + 1) % 1_000_000);
            JsonObject invalidTotp = request(client, api, "POST", "/bridge/verify-login",
                    "{\"username\":\"Alice\",\"password\":\"old-password\",\"totpCode\":\"" + wrongCode + "\"}", TOKEN);
            assertEquals("invalid_totp", invalidTotp.get("error").getAsString());
            JsonObject totpLogin = request(client, api, "POST", "/bridge/verify-login",
                    "{\"username\":\"Alice\",\"password\":\"old-password\",\"totpCode\":\""
                            + TotpVerifier.generateCode(TOTP_SECRET, Instant.now()) + "\"}", TOKEN);
            assertTrue(totpLogin.get("ok").getAsBoolean(), totpLogin::toString);
            assertFalse(totpLogin.has("totpSecret"));

            JsonObject badPasswordChange = request(client, api, "POST", "/bridge/player/Alice/change-password",
                    "{\"currentPassword\":\"wrong-password\",\"newPassword\":\"new-password\"}", TOKEN);
            assertEquals("invalid_current_password", badPasswordChange.get("error").getAsString());
            JsonObject passwordChange = request(client, api, "POST", "/bridge/player/Alice/change-password",
                    "{\"currentPassword\":\"old-password\",\"newPassword\":\"new-password\"}", TOKEN);
            assertTrue(passwordChange.get("ok").getAsBoolean());

            JsonObject skin = request(client, api, "POST", "/bridge/player/Alice/skin",
                    "{\"provider\":\"mojang\",\"target\":\"Notch\",\"variant\":\"classic\"}", TOKEN);
            assertTrue(skin.get("ok").getAsBoolean());
            assertFalse(skin.get("appliedLive").getAsBoolean());
            assertEquals("Notch", skin.get("skinTarget").getAsString());
            JsonObject injection = request(client, api, "POST", "/bridge/player/Alice/skin",
                    "{\"provider\":\"web\",\"target\":\"https://example.com/a.png\\\"; say hacked\",\"variant\":\"classic\"}", TOKEN);
            assertFalse(injection.get("ok").getAsBoolean());
            JsonObject cleared = request(client, api, "POST", "/bridge/player/Alice/skin",
                    "{\"provider\":\"default\",\"target\":\"\",\"variant\":\"classic\"}", TOKEN);
            assertTrue(cleared.get("ok").getAsBoolean());

            HttpResponse<String> profileResponse = rawRequest(client, api, "GET", "/bridge/player/alice", null, TOKEN);
            assertEquals(200, profileResponse.statusCode());
            JsonObject profile = JsonParser.parseString(profileResponse.body()).getAsJsonObject();
            assertEquals("Alice", profile.get("username").getAsString());
            assertTrue(profile.get("totpEnabled").getAsBoolean());
            assertFalse(profile.get("live").getAsJsonObject().get("online").getAsBoolean());
            assertTrue(profile.get("recentEvents").getAsJsonArray().size() >= 5);
            assertTrue(profile.get("recentEvents").toString().contains("password_changed"));
            assertTrue(profile.get("recentEvents").toString().contains("skin_changed"));

            JsonObject rescue = request(client, api, "POST", "/bridge/player/Alice/emergency-teleport", "{}", TOKEN);
            assertFalse(rescue.get("ok").getAsBoolean());
            assertEquals("not_falling_into_void", rescue.get("error").getAsString());
            assertEquals(401, rawRequest(client, api, "GET", "/bridge/player/Alice", null,
                    "wrong-token-that-is-longer-than-thirty-two").statusCode());
            assertEquals(404, rawRequest(client, api, "GET", "/bridge/player/Missing", null, TOKEN).statusCode());
        } finally {
            AuthEventLog.clear();
        }
    }

    private static JsonObject request(HttpClient client, ResetApiServer api, String method, String path,
                                      String body, String token) throws Exception {
        return JsonParser.parseString(rawRequest(client, api, method, path, body, token).body()).getAsJsonObject();
    }

    private static HttpResponse<String> rawRequest(HttpClient client, ResetApiServer api, String method, String path,
                                                   String body, String token) throws Exception {
        HttpRequest.BodyPublisher publisher = body == null
                ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body);
        return client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + api.port() + path))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .method(method, publisher).build(), HttpResponse.BodyHandlers.ofString());
    }
}
