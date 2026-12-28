package org.federatedzerotrust.delegation.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ConsentTransportTest {

    private static ConsentContext sample() {
        return new ConsentContext(
                "alice",
                "sam",
                new Operation("/customers/42/email", "PATCH", Map.of("email", "alice.new@example.org")),
                "7d1f6a52-0a3c-4b43-9c0e-1d1b3c5f9a11",
                1_000L,
                1_300L);
    }

    @Test
    void roundTripRestoresTheCanonicalJson() {
        String canonical = sample().canonicalJson();
        Map<String, String> params = ConsentTransport.encode(canonical);
        assertEquals(canonical, ConsentTransport.decode(params).orElseThrow());
    }

    @Test
    void everyPartFitsKeycloakLimits() {
        Map<String, String> params = ConsentTransport.encode(sample().canonicalJson());
        assertTrue(params.size() <= ConsentTransport.MAX_PARTS);
        for (String value : params.values()) {
            assertTrue(value.length() <= 200);
            assertFalse(value.isBlank());
        }
    }

    @Test
    void decodingIgnoresUnrelatedParametersAndOrder() {
        String canonical = sample().canonicalJson();
        Map<String, String> params = new LinkedHashMap<>(ConsentTransport.encode(canonical));
        params.put("binding_message", "BC-abc");
        params.put("scope", "openid");
        // Reverse the order to prove parts are joined by index, not by arrival.
        Map<String, String> reversed = new LinkedHashMap<>();
        params.entrySet().stream()
                .sorted(Map.Entry.<String, String>comparingByKey().reversed())
                .forEach(e -> reversed.put(e.getKey(), e.getValue()));
        assertEquals(canonical, ConsentTransport.decode(reversed).orElseThrow());
    }

    @Test
    void decodingRejectsGapsAndMissingParts() {
        Map<String, String> params = new LinkedHashMap<>(ConsentTransport.encode(sample().canonicalJson()));
        assertTrue(params.size() >= 2, "sample should need at least two parts");
        params.remove("cc_0");
        assertTrue(ConsentTransport.decode(params).isEmpty());
        assertTrue(ConsentTransport.decode(Map.of("scope", "openid")).isEmpty());
    }

    @Test
    void decodingRejectsInvalidBase64() {
        assertTrue(ConsentTransport.decode(Map.of("cc_0", "***not base64***")).isEmpty());
    }

    @Test
    void tooLargeOperationIsRejected() {
        String huge = "x".repeat(ConsentTransport.CHUNK_SIZE * ConsentTransport.MAX_PARTS);
        assertThrows(IllegalArgumentException.class, () -> ConsentTransport.encode(huge));
    }
}
