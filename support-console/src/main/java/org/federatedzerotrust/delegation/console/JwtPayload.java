package org.federatedzerotrust.delegation.console;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;

/**
 * Reads the claims of a JWT for display only.
 *
 * <p>The signature is NOT verified here. The console only shows tokens it received directly from
 * Keycloak's token endpoint. Resource servers must always verify signatures.
 */
final class JwtPayload {

    private JwtPayload() {
    }

    /** @return the claims as a JSON string, or null if the value is not a readable JWT */
    static String decode(String jwt) {
        JWTClaimsSet claims = claims(jwt);
        return claims == null ? null : claims.toString();
    }

    /** @return one string claim, or null */
    static String claim(String jwt, String name) {
        JWTClaimsSet claims = claims(jwt);
        if (claims == null) {
            return null;
        }
        Object value = claims.getClaim(name);
        return value instanceof String s ? s : null;
    }

    private static JWTClaimsSet claims(String jwt) {
        if (jwt == null) {
            return null;
        }
        try {
            return SignedJWT.parse(jwt).getJWTClaimsSet();
        } catch (ParseException e) {
            return null;
        }
    }
}
