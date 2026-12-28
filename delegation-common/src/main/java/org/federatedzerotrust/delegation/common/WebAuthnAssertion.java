package org.federatedzerotrust.delegation.common;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.Map;

/**
 * Server-side check of a WebAuthn assertion (a passkey signature), for ES256 credentials.
 *
 * <p>The challenge is the hash of the consent context, so a valid assertion proves that the holder
 * of the registered passkey, after user verification on the device, approved exactly that context.
 */
public final class WebAuthnAssertion {

    private static final int FLAG_UP = 0x01;
    private static final int FLAG_UV = 0x04;

    private WebAuthnAssertion() {
    }

    /**
     * @param expectedChallenge the challenge the server issued, base64url
     * @return the authenticator's new signature counter
     * @throws IllegalArgumentException if anything does not match
     */
    public static long verifyGet(
            PublicKey credentialKey,
            String expectedChallenge,
            String expectedOrigin,
            String rpId,
            byte[] authData,
            byte[] clientDataJson,
            byte[] signatureDer,
            long storedSignCount) {
        checkClientData(clientDataJson, "webauthn.get", expectedChallenge, expectedOrigin);
        if (authData == null || authData.length < 37) {
            throw new IllegalArgumentException("authenticator data too short");
        }
        byte[] rpIdHash = Es256.sha256(rpId.getBytes(StandardCharsets.UTF_8));
        if (!Es256.equal(rpIdHash, Es256.copy(authData, 0, 32))) {
            throw new IllegalArgumentException("wrong relying party");
        }
        int flags = authData[32] & 0xff;
        if ((flags & FLAG_UP) == 0 || (flags & FLAG_UV) == 0) {
            throw new IllegalArgumentException("user presence and verification are required");
        }
        long counter = ((long) (authData[33] & 0xff) << 24) | ((authData[34] & 0xff) << 16)
                | ((authData[35] & 0xff) << 8) | (authData[36] & 0xff);
        if ((counter != 0 || storedSignCount != 0) && counter <= storedSignCount) {
            throw new IllegalArgumentException("signature counter did not increase");
        }
        byte[] clientHash = Es256.sha256(clientDataJson);
        byte[] signed = new byte[authData.length + clientHash.length];
        System.arraycopy(authData, 0, signed, 0, authData.length);
        System.arraycopy(clientHash, 0, signed, authData.length, clientHash.length);
        if (signatureDer == null || !Es256.verifyDer(credentialKey, signed, signatureDer)) {
            throw new IllegalArgumentException("bad signature");
        }
        return counter;
    }

    /** Checks the client data of a registration (type, challenge and origin). */
    public static void checkCreate(byte[] clientDataJson, String expectedChallenge, String expectedOrigin) {
        checkClientData(clientDataJson, "webauthn.create", expectedChallenge, expectedOrigin);
    }

    private static void checkClientData(byte[] clientDataJson, String type, String challenge, String origin) {
        Map<String, Object> cd;
        try {
            cd = MiniJson.parseObject(new String(clientDataJson, StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("unreadable client data");
        }
        if (!type.equals(cd.get("type"))) {
            throw new IllegalArgumentException("wrong ceremony type");
        }
        if (!challenge.equals(cd.get("challenge"))) {
            throw new IllegalArgumentException("challenge mismatch");
        }
        if (!origin.equals(cd.get("origin"))) {
            throw new IllegalArgumentException("origin mismatch");
        }
        if (Boolean.TRUE.equals(cd.get("crossOrigin"))) {
            throw new IllegalArgumentException("cross-origin ceremony");
        }
    }
}
