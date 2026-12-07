package ru.ldpe.dialogauth;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public final class ResetApiServer implements AutoCloseable {
    private static final Gson GSON = new Gson();
    private final AccountStore accounts;
    private final ResetCodeStore resetCodes;
    private final String token;
    private final int port;
    private final VoidRescueService voidRescue;
    private HttpServer server;
    private ExecutorService executor;

    public ResetApiServer(AccountStore accounts, ResetCodeStore resetCodes, String token, int port) {
        this(accounts, resetCodes, token, port, new VoidRescueService());
    }

    public ResetApiServer(AccountStore accounts, ResetCodeStore resetCodes, String token, int port,
                          VoidRescueService voidRescue) {
        this.accounts = accounts;
        this.resetCodes = resetCodes;
        this.token = token;
        this.port = port;
        this.voidRescue = voidRescue;
    }

    public void start() throws IOException {
        if (token.length() < 32) throw new IllegalArgumentException("reset-api-token must contain at least 32 characters");
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "dialogauth-reset-api");
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(executor);
        server.createContext("/reset", this::handle);
        server.createContext("/bridge/verify-login", this::handle);
        server.createContext("/bridge/player/", this::handle);
        server.start();
        DialogAuth.LOGGER.info("Password reset and profile bridge API listening on 127.0.0.1:{}", server.getAddress().getPort());
    }

    public int port() {
        if (server == null) throw new IllegalStateException("Reset API is not started");
        return server.getAddress().getPort();
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            if (!authorized(exchange)) {
                respond(exchange, 401, "{\"ok\":false}");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/reset")) {
                requireMethod(exchange, "POST");
                handleReset(exchange);
            } else if (path.equals("/bridge/verify-login")) {
                requireMethod(exchange, "POST");
                handleVerifyLogin(exchange);
            } else if (path.startsWith("/bridge/player/")) {
                handlePlayer(exchange, path.substring("/bridge/player/".length()));
            } else {
                respond(exchange, 404, "{\"ok\":false,\"error\":\"not_found\"}");
            }
        } catch (ApiException e) {
            respond(exchange, e.status, error(e.getMessage()));
        } catch (Exception e) {
            DialogAuth.LOGGER.warn("Profile bridge request failed: {}", e.getMessage());
            respond(exchange, 400, error("invalid_request"));
        } finally {
            exchange.close();
        }
    }

    private boolean authorized(HttpExchange exchange) {
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        String expected = "Bearer " + token;
        return authorization != null && MessageDigest.isEqual(authorization.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8));
    }

    private static void requireMethod(HttpExchange exchange, String method) throws ApiException {
        if (!exchange.getRequestMethod().equals(method)) throw new ApiException(405, "method_not_allowed");
    }

    private void handleReset(HttpExchange exchange) throws Exception {
        JsonObject json = readJson(exchange);
        String username = requiredString(json, "username");
        String code = requiredString(json, "code");
        char[] password = requiredString(json, "password").toCharArray();
        try {
            var uuid = accounts.findUuidByUsername(username);
            boolean reset = uuid.isPresent() && resetCodes.reset(accounts, uuid.get(), code, password);
            if (reset) AuthEventLog.log(username, "password_changed", remoteIp(exchange), "reset_code");
            respond(exchange, 200, reset ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"invalid_or_expired\"}");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void handleVerifyLogin(HttpExchange exchange) throws Exception {
        JsonObject json = readJson(exchange);
        String username = requiredString(json, "username");
        char[] password = requiredString(json, "password").toCharArray();
        try {
            Optional<AccountStore.AccountInfo> found = accounts.findAccount(username);
            if (found.isEmpty() || !accounts.checkPassword(found.get().uuid(), found.get().username(), password, true)) {
                AuthEventLog.log(username, "login_failed", remoteIp(exchange), "bridge_invalid_password");
                respond(exchange, 200, error("invalid_credentials"));
                return;
            }
            AccountStore.AccountInfo account = found.get();
            if (account.totpEnabled()) {
                String code = optionalString(json, "totpCode");
                if (code == null || code.isBlank()) {
                    respond(exchange, 200, "{\"ok\":false,\"error\":\"totp_required\",\"totpRequired\":true}");
                    return;
                }
                if (!accounts.verifyTotp(account.uuid(), account.username(), code, true)) {
                    AuthEventLog.log(username, "totp_failed", remoteIp(exchange), "bridge_invalid_totp");
                    respond(exchange, 200, "{\"ok\":false,\"error\":\"invalid_totp\",\"totpRequired\":true}");
                    return;
                }
            }
            if (!accounts.markLogin(account.uuid(), account.username(), true)) {
                respond(exchange, 200, error("invalid_credentials"));
                return;
            }
            account = accounts.findAccount(username).orElseThrow();
            AuthEventLog.log(username, "login_success", remoteIp(exchange), "bridge");
            JsonObject response = accountJson(account);
            response.addProperty("ok", true);
            respondJson(exchange, 200, response);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private void handlePlayer(HttpExchange exchange, String username) throws Exception {
        if (username.isEmpty()) {
            respond(exchange, 404, error("not_found"));
            return;
        }
        String suffix = "";
        int separator = username.indexOf('/');
        if (separator >= 0) {
            suffix = username.substring(separator);
            username = username.substring(0, separator);
        }
        Optional<AccountStore.AccountInfo> found = accounts.findAccount(username);
        if (found.isEmpty()) {
            respond(exchange, 404, error("not_found"));
            return;
        }
        AccountStore.AccountInfo account = found.get();
        switch (suffix) {
            case "" -> {
                requireMethod(exchange, "GET");
                JsonObject response = accountJson(account);
                response.addProperty("ok", true);
                response.add("live", GSON.toJsonTree(voidRescue.inspectPlayer(account.username())));
                response.add("recentEvents", GSON.toJsonTree(AuthEventLog.recent(account.username())));
                respondJson(exchange, 200, response);
            }
            case "/auth-settings" -> {
                requireMethod(exchange, "POST");
                updateAuthSettings(exchange, account);
            }
            case "/change-password" -> {
                requireMethod(exchange, "POST");
                changePassword(exchange, account);
            }
            case "/skin" -> {
                requireMethod(exchange, "POST");
                updateSkin(exchange, account);
            }
            case "/emergency-teleport" -> {
                requireMethod(exchange, "POST");
                var result = voidRescue.emergencyTeleport(account.username(), remoteIp(exchange));
                JsonObject response = new JsonObject();
                response.addProperty("ok", result.ok());
                if (result.error() != null) response.addProperty("error", result.error());
                response.addProperty("message", result.message());
                respondJson(exchange, 200, response);
            }
            default -> respond(exchange, 404, error("not_found"));
        }
    }

    private void updateAuthSettings(HttpExchange exchange, AccountStore.AccountInfo account) throws Exception {
        JsonObject json = readJson(exchange);
        String authMethod = optionalString(json, "authMethod");
        Boolean totpEnabled = json.has("totpEnabled") && !json.get("totpEnabled").isJsonNull()
                ? json.get("totpEnabled").getAsBoolean() : null;
        String totpSecret = optionalString(json, "totpSecret");
        boolean clearTotp = json.has("clearTotp") && json.get("clearTotp").getAsBoolean();
        try {
            AccountStore.AccountInfo updated = accounts.updateAuthSettings(account.uuid(), authMethod, totpEnabled,
                    totpSecret, clearTotp);
            AuthEventLog.log(account.username(), "auth_settings_changed", remoteIp(exchange),
                    "authMethod=" + updated.authMethod() + ",totpEnabled=" + updated.totpEnabled());
            JsonObject response = new JsonObject();
            response.addProperty("ok", true);
            response.addProperty("authMethod", updated.authMethod());
            response.addProperty("totpEnabled", updated.totpEnabled());
            respondJson(exchange, 200, response);
        } catch (IllegalArgumentException e) {
            respond(exchange, 200, error(e.getMessage()));
        }
    }

    private void changePassword(HttpExchange exchange, AccountStore.AccountInfo account) throws Exception {
        JsonObject json = readJson(exchange);
        char[] current = requiredString(json, "currentPassword").toCharArray();
        char[] replacement = requiredString(json, "newPassword").toCharArray();
        try {
            if (replacement.length < 8 || replacement.length > 128) {
                respond(exchange, 200, error("invalid_new_password"));
                return;
            }
            if (!accounts.changePassword(account.uuid(), account.username(), current, replacement)) {
                respond(exchange, 200, error("invalid_current_password"));
                return;
            }
            AuthEventLog.log(account.username(), "password_changed", remoteIp(exchange), "bridge");
            respond(exchange, 200, "{\"ok\":true}");
        } finally {
            Arrays.fill(current, '\0');
            Arrays.fill(replacement, '\0');
        }
    }

    private void updateSkin(HttpExchange exchange, AccountStore.AccountInfo account) throws Exception {
        JsonObject json = readJson(exchange);
        String provider = requiredString(json, "provider");
        String target = optionalString(json, "target");
        String variant = optionalString(json, "variant");
        try {
            AccountStore.AccountInfo updated = accounts.updateSkin(account.uuid(), provider, target, variant);
            boolean appliedLive = applySkinLive(updated);
            AuthEventLog.log(account.username(), "skin_changed", remoteIp(exchange),
                    "provider=" + updated.skinProvider() + ",appliedLive=" + appliedLive);
            JsonObject response = new JsonObject();
            response.addProperty("ok", true);
            response.addProperty("appliedLive", appliedLive);
            response.addProperty("skinProvider", updated.skinProvider());
            response.addProperty("skinTarget", updated.skinTarget());
            response.addProperty("skinVariant", updated.skinVariant());
            respondJson(exchange, 200, response);
        } catch (IllegalArgumentException e) {
            respond(exchange, 200, error(e.getMessage()));
        }
    }

    private boolean applySkinLive(AccountStore.AccountInfo account) {
        var minecraft = voidRescue.server();
        if (minecraft == null) return false;
        if (!account.username().matches("[A-Za-z0-9_]{1,16}")) return false;
        String player = account.username();
        String command = switch (account.skinProvider()) {
            case "mojang" -> "skin set mojang " + account.skinTarget() + " " + player;
            case "ely.by" -> "skin set ely.by " + account.skinTarget() + " " + player;
            case "web" -> "skin set web " + account.skinVariant() + " " + account.skinTarget() + " " + player;
            case "default" -> "skin clear " + player;
            default -> throw new IllegalArgumentException("invalid_skin_provider");
        };
        try {
            minecraft.submit(() -> minecraft.getCommands().performPrefixedCommand(minecraft.createCommandSourceStack(), command))
                    .get(3, TimeUnit.SECONDS);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception e) {
            DialogAuth.LOGGER.warn("Could not apply SkinRestorer command for {}: {}", player, e.getMessage());
            return false;
        }
    }

    private static JsonObject accountJson(AccountStore.AccountInfo account) {
        JsonObject response = new JsonObject();
        response.addProperty("uuid", account.uuid().toString());
        response.addProperty("username", account.username());
        response.addProperty("authMethod", account.authMethod());
        response.addProperty("totpEnabled", account.totpEnabled());
        response.addProperty("createdAt", account.createdAt());
        response.addProperty("lastLogin", account.lastLogin());
        response.addProperty("skinProvider", account.skinProvider());
        response.addProperty("skinTarget", account.skinTarget());
        response.addProperty("skinVariant", account.skinVariant());
        return response;
    }

    private static JsonObject readJson(HttpExchange exchange) throws IOException {
        String contentLength = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLength != null && Long.parseLong(contentLength) > 2048) throw new ApiException(413, "too_large");
        byte[] body = exchange.getRequestBody().readNBytes(2049);
        if (body.length > 2048) throw new ApiException(413, "too_large");
        return JsonParser.parseString(new String(body, StandardCharsets.UTF_8)).getAsJsonObject();
    }

    private static String requiredString(JsonObject json, String key) {
        if (!json.has(key) || json.get(key).isJsonNull()) throw new IllegalArgumentException("missing_" + key);
        return json.get(key).getAsString();
    }

    private static String optionalString(JsonObject json, String key) {
        return !json.has(key) || json.get(key).isJsonNull() ? null : json.get(key).getAsString();
    }

    private static String remoteIp(HttpExchange exchange) {
        InetSocketAddress address = exchange.getRemoteAddress();
        if (address == null) return "unknown";
        return address.getAddress() == null ? address.getHostString() : address.getAddress().getHostAddress();
    }

    private static String error(String error) {
        JsonObject response = new JsonObject();
        response.addProperty("ok", false);
        response.addProperty("error", error == null ? "invalid_request" : error);
        return GSON.toJson(response);
    }

    private static void respondJson(HttpExchange exchange, int status, JsonObject body) throws IOException {
        respond(exchange, status, GSON.toJson(body));
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    @Override
    public void close() {
        if (server != null) server.stop(0);
        if (executor != null) executor.shutdownNow();
    }

    private static final class ApiException extends IllegalArgumentException {
        private final int status;

        private ApiException(int status, String message) {
            super(message);
            this.status = status;
        }
    }
}
