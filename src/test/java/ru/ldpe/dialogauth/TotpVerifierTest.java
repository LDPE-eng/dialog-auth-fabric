package ru.ldpe.dialogauth;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class TotpVerifierTest {
    private static final String RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @Test void rfc6238Sha1VectorsUseSixDigitTruncation() throws Exception {
        long[] times = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000L};
        String[] codes = {"287082", "081804", "050471", "005924", "279037", "353130"};
        for (int i = 0; i < times.length; i++) {
            Instant timestamp = Instant.ofEpochSecond(times[i]);
            assertEquals(codes[i], TotpVerifier.generateCode(RFC_SECRET, timestamp));
            assertTrue(TotpVerifier.verify(RFC_SECRET, codes[i], timestamp));
        }
    }

    @Test void acceptsAdjacentStepsAndNormalizedBase32() {
        String normalized = "gezd gnbvgy3tqojqgezdgnbvgy3tqojq==";
        assertTrue(TotpVerifier.verify(normalized, "287082", Instant.ofEpochSecond(59)));
        assertTrue(TotpVerifier.verify(normalized, "287082", Instant.ofEpochSecond(89)));
        assertFalse(TotpVerifier.verify(normalized, "287082", Instant.ofEpochSecond(90)));
        assertEquals(RFC_SECRET, TotpVerifier.normalizeSecret(normalized));
    }

    @Test void rejectsMalformedSecretsAndCodes() {
        assertFalse(TotpVerifier.verify(RFC_SECRET, "287082 ", Instant.ofEpochSecond(59)));
        assertFalse(TotpVerifier.verify(RFC_SECRET, "0287082", Instant.ofEpochSecond(59)));
        assertFalse(TotpVerifier.verify(RFC_SECRET, "abcdef", Instant.ofEpochSecond(59)));
        assertFalse(TotpVerifier.verify("not-base32-1", "287082", Instant.ofEpochSecond(59)));
        assertFalse(TotpVerifier.verify("", "287082", Instant.ofEpochSecond(59)));
        assertFalse(TotpVerifier.verify(null, "287082", Instant.ofEpochSecond(59)));
    }
}
