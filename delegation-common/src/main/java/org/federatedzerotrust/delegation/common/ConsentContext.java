package org.federatedzerotrust.delegation.common;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A reduced form of the consent context G from the paper: who is delegating (subject), who acts
 * (actor), exactly what is approved (a list of operations, each with its use limit), plus a nonce
 * and a validity window.
 *
 * <p>The approval device signs {@link #hash()}, so an approval can only ever cover this exact
 * context. Later phases add the remaining fields of G (client, resource objects, actor
 * authentication context, policy bounds, and so on).
 */
public record ConsentContext(
        String subject,
        String actor,
        List<Grant> grants,
        String nonce,
        long issuedAtEpochSeconds,
        long expiresAtEpochSeconds) {

    public ConsentContext {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(grants, "grants");
        Objects.requireNonNull(nonce, "nonce");
        if (grants.isEmpty()) {
            throw new IllegalArgumentException("at least one operation is required");
        }
        grants = List.copyOf(grants);
        if (expiresAtEpochSeconds <= issuedAtEpochSeconds) {
            throw new IllegalArgumentException("expiry must be after issue time");
        }
    }

    /** A context for one operation that may be used once. */
    public ConsentContext(String subject, String actor, Operation operation, String nonce,
                          long issuedAtEpochSeconds, long expiresAtEpochSeconds) {
        this(subject, actor, List.of(new Grant(operation, 1)), nonce, issuedAtEpochSeconds, expiresAtEpochSeconds);
    }

    /** Canonical JSON of the whole context. */
    public String canonicalJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("subject", subject);
        m.put("actor", actor);
        List<Object> ops = new ArrayList<>();
        for (Grant g : grants) {
            ops.add(g.toMap());
        }
        m.put("ops", ops);
        m.put("nonce", nonce);
        m.put("iat", issuedAtEpochSeconds);
        m.put("exp", expiresAtEpochSeconds);
        return CanonicalJson.write(m);
    }

    /** SHA-256 of the canonical JSON, base64url without padding. */
    public String hash() {
        return hashOf(canonicalJson());
    }

    /** SHA-256 of an already canonical JSON string, base64url without padding. */
    public static String hashOf(String canonicalJson) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] digest = sha.digest(canonicalJson.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required but not available", e);
        }
    }

    /**
     * Short code that both the agent and the customer can see, for example {@code BC-aL-HyWY1QFZj}.
     * It is the CIBA {@code binding_message}: Keycloak only accepts up to 50 characters from the set
     * {@code a-z A-Z 0-9 - . _ + / ! ? #}, so the full operation cannot travel there.
     */
    public String shortCode() {
        return shortCodeOf(canonicalJson());
    }

    /** Short code for an already canonical JSON string. */
    public static String shortCodeOf(String canonicalJson) {
        return "BC-" + hashOf(canonicalJson).substring(0, 12);
    }
}
