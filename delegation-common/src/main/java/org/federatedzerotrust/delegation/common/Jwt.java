package org.federatedzerotrust.delegation.common;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Compact JWS with ES256 only. Verification rejects every other algorithm, including "none", and
 * a key id that the caller does not know.
 */
public final class Jwt {

    private Jwt() {
    }

    /** A verified token: its header and its claims. */
    public record Parsed(Map<String, Object> header, Map<String, Object> claims) {
    }

    public static String sign(Map<String, Object> claims, java.security.PrivateKey key, String kid, String typ) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("kid", kid);
        header.put("typ", typ);
        String signingInput = b64(CanonicalJson.write(header)) + "." + b64(CanonicalJson.write(claims));
        byte[] sig = Es256.signRaw(key, signingInput.getBytes(StandardCharsets.US_ASCII));
        return signingInput + "." + Es256.b64(sig);
    }

    /**
     * @param keys finds the public key for a key id, or returns null
     * @throws IllegalArgumentException on any problem. The message is for logs, not for clients.
     */
    public static Parsed verify(String jwt, Function<String, PublicKey> keys) {
        if (jwt == null) {
            throw new IllegalArgumentException("no token");
        }
        String[] parts = jwt.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("not a compact JWS");
        }
        Map<String, Object> header;
        Map<String, Object> claims;
        byte[] sig;
        try {
            header = MiniJson.parseObject(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
            claims = MiniJson.parseObject(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
            sig = Base64.getUrlDecoder().decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("malformed token");
        }
        if (!"ES256".equals(header.get("alg"))) {
            throw new IllegalArgumentException("unsupported algorithm");
        }
        Object kid = header.get("kid");
        PublicKey key = kid instanceof String k ? keys.apply(k) : null;
        if (key == null) {
            throw new IllegalArgumentException("unknown key");
        }
        byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        if (!Es256.verifyRaw(key, input, sig)) {
            throw new IllegalArgumentException("bad signature");
        }
        return new Parsed(header, claims);
    }

    private static String b64(String json) {
        return Es256.b64(json.getBytes(StandardCharsets.UTF_8));
    }
}
