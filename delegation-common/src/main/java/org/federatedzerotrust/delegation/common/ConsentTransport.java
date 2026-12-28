package org.federatedzerotrust.delegation.common;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Carries a consent context through Keycloak's CIBA request as a few short extra parameters.
 *
 * <p>Stock Keycloak silently ignores any additional request parameter whose value is longer than
 * 200 characters and keeps at most 5 of them (read from its source, December 2026). The canonical
 * consent context is usually longer, so it is base64url-encoded (plain ASCII, no spaces) and split
 * into parts named {@code cc_0}, {@code cc_1}, and so on.
 *
 * <p>This is a workaround for stock Keycloak. The paper's design has the authorization server
 * store the consent context itself, which a later phase does with a Keycloak extension.
 */
public final class ConsentTransport {

    public static final String PARAM_PREFIX = "cc_";

    /** Below Keycloak's 200-character limit, with some margin. */
    public static final int CHUNK_SIZE = 190;

    /** Keycloak keeps at most 5 additional parameters. */
    public static final int MAX_PARTS = 5;

    private static final Pattern PART_NAME = Pattern.compile("^" + PARAM_PREFIX + "(\\d+)$");

    private ConsentTransport() {
    }

    /**
     * @return parameters to add to the CIBA request, in order
     * @throws IllegalArgumentException if the context is too large for stock Keycloak
     */
    public static Map<String, String> encode(String canonicalJson) {
        String encoded = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(canonicalJson.getBytes(StandardCharsets.UTF_8));
        int parts = (encoded.length() + CHUNK_SIZE - 1) / CHUNK_SIZE;
        if (parts > MAX_PARTS) {
            throw new IllegalArgumentException(
                    "operation too large for stock Keycloak limits (" + encoded.length()
                            + " encoded characters, at most " + (CHUNK_SIZE * MAX_PARTS) + ")");
        }
        Map<String, String> params = new LinkedHashMap<>();
        for (int i = 0; i < parts; i++) {
            int from = i * CHUNK_SIZE;
            int to = Math.min(encoded.length(), from + CHUNK_SIZE);
            params.put(PARAM_PREFIX + i, encoded.substring(from, to));
        }
        return params;
    }

    /**
     * Rebuilds the canonical JSON from request parameters. Unrelated parameters are ignored.
     *
     * @return the canonical JSON, or empty if the parts are missing, have gaps or are not valid
     */
    public static Optional<String> decode(Map<String, ?> params) {
        TreeMap<Integer, String> parts = new TreeMap<>();
        for (Map.Entry<String, ?> e : params.entrySet()) {
            Matcher m = PART_NAME.matcher(e.getKey());
            if (m.matches() && e.getValue() != null) {
                try {
                    parts.put(Integer.parseInt(m.group(1)), e.getValue().toString());
                } catch (NumberFormatException ignored) {
                    return Optional.empty();
                }
            }
        }
        if (parts.isEmpty()) {
            return Optional.empty();
        }
        StringBuilder joined = new StringBuilder();
        int expected = 0;
        for (Map.Entry<Integer, String> e : parts.entrySet()) {
            if (e.getKey() != expected++) {
                return Optional.empty();
            }
            joined.append(e.getValue());
        }
        try {
            return Optional.of(new String(Base64.getUrlDecoder().decode(joined.toString()), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
