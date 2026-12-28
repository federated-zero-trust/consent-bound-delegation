package org.federatedzerotrust.delegation.as;

import com.nimbusds.jwt.JWTClaimsSet;
import java.text.ParseException;
import java.util.Locale;
import org.federatedzerotrust.delegation.common.ProtocolException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Establishes which customer is using an approval device. The customer signs in to the approval app
 * with Keycloak, and the app presents that access token on every call. The customer's name comes
 * from the verified token and from nowhere else, so one customer cannot act as another.
 *
 * <p>Tokens are accepted only if they were issued to the customer app. An agent's token from the
 * support console sign-in does not qualify.
 */
@Component
class CustomerVerifier {

    private final KeycloakTokens tokens;
    private final String customerClientId;

    CustomerVerifier(KeycloakTokens tokens, @Value("${keycloak.customer-client-id}") String customerClientId) {
        this.tokens = tokens;
        this.customerClientId = customerClientId;
    }

    /** @param authorization the Authorization header: {@code Bearer <Keycloak access token>} */
    String authenticate(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new ProtocolException("invalid_token", "a customer sign-in is required");
        }
        JWTClaimsSet claims = tokens.verify(authorization.substring(7).trim());
        try {
            if (!customerClientId.equals(claims.getStringClaim("azp"))) {
                throw new ProtocolException("invalid_token", "the token was not issued for the customer app");
            }
            String name = claims.getStringClaim("preferred_username");
            if (name == null || name.isBlank()) {
                throw new ProtocolException("invalid_token", "the token names no user");
            }
            return name.trim().toLowerCase(Locale.ROOT);
        } catch (ParseException e) {
            throw new ProtocolException("invalid_token", "the token is not valid");
        }
    }
}
