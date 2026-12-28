package org.federatedzerotrust.delegation.common;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** ES256 (ECDSA with P-256 and SHA-256) helpers on top of the JDK. No other crypto library is used. */
public final class Es256 {

    private Es256() {
    }

    public static KeyPair generate() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            return g.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Signs and returns the raw R||S form that JOSE uses (64 bytes). */
    public static byte[] signRaw(PrivateKey key, byte[] data) {
        try {
            Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
            sig.initSign(key);
            sig.update(data);
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static boolean verifyRaw(PublicKey key, byte[] data, byte[] raw) {
        return verify("SHA256withECDSAinP1363Format", key, data, raw);
    }

    /** Verifies the ASN.1 DER signature form that WebAuthn authenticators produce. */
    public static boolean verifyDer(PublicKey key, byte[] data, byte[] der) {
        return verify("SHA256withECDSA", key, data, der);
    }

    private static boolean verify(String algorithm, PublicKey key, byte[] data, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(algorithm);
            sig.initVerify(key);
            sig.update(data);
            return sig.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Parses a SubjectPublicKeyInfo (what WebAuthn's getPublicKey() returns) as a P-256 public key. */
    public static ECPublicKey fromSpki(byte[] spki) {
        try {
            PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
            if (!(key instanceof ECPublicKey ec) || ec.getParams().getOrder().bitLength() != 256) {
                throw new IllegalArgumentException("not a P-256 key");
            }
            return ec;
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("unreadable public key");
        }
    }

    /** The public key as a JWK, with the RFC 7638 thumbprint as its default key id. */
    public static Map<String, Object> toJwk(ECPublicKey key, String kid) {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", b64(fixed(key.getW().getAffineX())));
        jwk.put("y", b64(fixed(key.getW().getAffineY())));
        jwk.put("alg", "ES256");
        jwk.put("use", "sig");
        jwk.put("kid", kid == null ? thumbprint(key) : kid);
        return jwk;
    }

    public static ECPublicKey fromJwk(Map<String, Object> jwk) {
        try {
            if (!"EC".equals(jwk.get("kty")) || !"P-256".equals(jwk.get("crv"))) {
                throw new IllegalArgumentException("not a P-256 JWK");
            }
            BigInteger x = new BigInteger(1, Base64.getUrlDecoder().decode((String) jwk.get("x")));
            BigInteger y = new BigInteger(1, Base64.getUrlDecoder().decode((String) jwk.get("y")));
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
            return (ECPublicKey) KeyFactory.getInstance("EC")
                    .generatePublic(new ECPublicKeySpec(new ECPoint(x, y), spec));
        } catch (GeneralSecurityException | ClassCastException | NullPointerException e) {
            throw new IllegalArgumentException("unreadable JWK");
        }
    }

    /** RFC 7638 JWK thumbprint, base64url. */
    public static String thumbprint(ECPublicKey key) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("crv", "P-256");
        m.put("kty", "EC");
        m.put("x", b64(fixed(key.getW().getAffineX())));
        m.put("y", b64(fixed(key.getW().getAffineY())));
        return b64(sha256(CanonicalJson.write(m).getBytes(StandardCharsets.UTF_8)));
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static byte[] fixed(BigInteger v) {
        byte[] raw = v.toByteArray();
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    /** Constant-time comparison. */
    public static boolean equal(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }

    static byte[] copy(byte[] a, int from, int to) {
        return Arrays.copyOfRange(a, from, to);
    }
}
