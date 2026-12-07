package ru.ldpe.dialogauth;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class TotpVerifier {
    private static final int STEP_SECONDS = 30;
    private static final int DIGITS = 6;

    private TotpVerifier() {}

    public static boolean verify(String secret, String code) {
        return verify(secret, code, Instant.now());
    }

    public static boolean verify(String secret, String code, Instant timestamp) {
        if (code == null || !code.matches("[0-9]{6}")) return false;
        try {
            byte[] key = decodeBase32(secret);
            if (key.length == 0) return false;
            long step = Math.floorDiv(timestamp.getEpochSecond(), STEP_SECONDS);
            byte[] submitted = code.getBytes(StandardCharsets.US_ASCII);
            boolean valid = false;
            for (int offset = -1; offset <= 1; offset++) {
                byte[] expected = generateCode(key, step + offset).getBytes(StandardCharsets.US_ASCII);
                valid |= MessageDigest.isEqual(expected, submitted);
            }
            return valid;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    public static String generateCode(String secret, Instant timestamp) throws GeneralSecurityException {
        byte[] key = decodeBase32(secret);
        if (key.length == 0) throw new IllegalArgumentException("TOTP secret is empty");
        return generateCode(key, Math.floorDiv(timestamp.getEpochSecond(), STEP_SECONDS));
    }

    public static String normalizeSecret(String secret) {
        if (secret == null) throw new IllegalArgumentException("TOTP secret is missing");
        StringBuilder normalized = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char character = secret.charAt(i);
            if (Character.isWhitespace(character) || character == '=') continue;
            char upper = Character.toUpperCase(character);
            if ((upper < 'A' || upper > 'Z') && (upper < '2' || upper > '7')) {
                throw new IllegalArgumentException("TOTP secret is not Base32");
            }
            normalized.append(upper);
        }
        if (normalized.isEmpty()) throw new IllegalArgumentException("TOTP secret is empty");
        decodeBase32(normalized.toString());
        return normalized.toString();
    }

    private static String generateCode(byte[] key, long step) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        int offset = digest[digest.length - 1] & 0x0f;
        int binary = ((digest[offset] & 0x7f) << 24)
                | ((digest[offset + 1] & 0xff) << 16)
                | ((digest[offset + 2] & 0xff) << 8)
                | (digest[offset + 3] & 0xff);
        return String.format("%0" + DIGITS + "d", binary % 1_000_000);
    }

    private static byte[] decodeBase32(String secret) {
        String normalized = normalizeSecretWithoutDecoding(secret);
        ByteArrayOutputStream output = new ByteArrayOutputStream(normalized.length() * 5 / 8);
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < normalized.length(); i++) {
            char character = normalized.charAt(i);
            int value;
            if (character >= 'A' && character <= 'Z') value = character - 'A';
            else value = character - '2' + 26;
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8) {
                output.write((buffer >>> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return output.toByteArray();
    }

    private static String normalizeSecretWithoutDecoding(String secret) {
        if (secret == null) throw new IllegalArgumentException("TOTP secret is missing");
        StringBuilder normalized = new StringBuilder(secret.length());
        for (int i = 0; i < secret.length(); i++) {
            char character = secret.charAt(i);
            if (Character.isWhitespace(character) || character == '=') continue;
            char upper = Character.toUpperCase(character);
            if ((upper < 'A' || upper > 'Z') && (upper < '2' || upper > '7')) {
                throw new IllegalArgumentException("TOTP secret is not Base32");
            }
            normalized.append(upper);
        }
        return normalized.toString();
    }
}
