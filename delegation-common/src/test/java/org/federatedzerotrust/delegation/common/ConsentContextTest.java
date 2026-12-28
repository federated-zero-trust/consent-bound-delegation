package org.federatedzerotrust.delegation.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class ConsentContextTest {

    private static ConsentContext sample(Map<String, String> params) {
        return new ConsentContext(
                "customer-42",
                "agent-7",
                new Operation("/customers/42/email", "PATCH", params),
                "n-123",
                1_000L,
                1_300L);
    }

    @Test
    void canonicalFormSortsKeysAndOmitsWhitespace() {
        ConsentContext c = sample(Map.of("email", "a@example.org"));
        assertEquals(
                "{\"actor\":\"agent-7\",\"exp\":1300,\"iat\":1000,\"nonce\":\"n-123\","
                        + "\"ops\":[{\"max_uses\":1,\"op\":{\"action\":\"PATCH\",\"params\":"
                        + "{\"email\":\"a@example.org\"},\"resource\":\"/customers/42/email\"}}],"
                        + "\"subject\":\"customer-42\"}",
                c.canonicalJson());
    }

    @Test
    void hashDoesNotDependOnParameterInsertionOrder() {
        Map<String, String> a = new LinkedHashMap<>();
        a.put("x", "1");
        a.put("y", "2");
        Map<String, String> b = new LinkedHashMap<>();
        b.put("y", "2");
        b.put("x", "1");
        assertEquals(sample(a).hash(), sample(b).hash());
    }

    @Test
    void hashChangesWhenTheApprovedOperationChanges() {
        assertNotEquals(
                sample(Map.of("email", "a@example.org")).hash(),
                sample(Map.of("email", "b@example.org")).hash());
    }

    @Test
    void rejectsExpiryBeforeIssueTime() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new ConsentContext(
                        "s", "a", new Operation("/r", "GET", Map.of()), "n", 10L, 10L));
    }

    @Test
    void shortCodeFitsKeycloakBindingMessageRuleAndMatchesCanonicalForm() {
        ConsentContext c = sample(Map.of("email", "a@example.org"));
        // Keycloak CIBA accepts 1..50 characters from this set only.
        assertTrue(Pattern.matches("^[a-zA-Z0-9-._+/!?#]{1,50}$", c.shortCode()));
        assertEquals(c.shortCode(), ConsentContext.shortCodeOf(c.canonicalJson()));
        assertEquals("BC-" + c.hash().substring(0, 12), c.shortCode());
    }

    @Test
    void escapesControlCharactersInStrings() {
        assertEquals("\"a\\n\\\"b\\u0001\"", CanonicalJson.write("a\n\"b\u0001"));
    }
}
