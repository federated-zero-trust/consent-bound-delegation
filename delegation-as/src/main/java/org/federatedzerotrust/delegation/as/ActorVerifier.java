package org.federatedzerotrust.delegation.as;

import com.nimbusds.jwt.JWTClaimsSet;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.ParseException;
import java.util.Base64;
import org.federatedzerotrust.delegation.common.Actor;
import org.federatedzerotrust.delegation.common.ProtocolException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Establishes who the actor is. The client (the support console) authenticates with its own
 * credentials, and the agent presents the access token that Keycloak issued to them at sign-in.
 */
@Component
class ActorVerifier {

    private final KeycloakTokens tokens;
    private final String agentClientId;
    private final String clientId;
    private final byte[] expectedBasic;

    ActorVerifier(
            KeycloakTokens tokens,
            @Value("${keycloak.agent-client-id}") String agentClientId,
            @Value("${as.client-id}") String clientId,
            @Value("${as.client-secret}") String clientSecret) {
        this.tokens = tokens;
        this.agentClientId = agentClientId;
        this.clientId = clientId;
        this.expectedBasic = ("Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8)))
                .getBytes(StandardCharsets.UTF_8);
    }

    /**
     * @param authorization the Authorization header of the request (client credentials)
     * @param actorToken the agent's access token from Keycloak
     */
    Actor authenticate(String authorization, String actorToken) {
        byte[] given = authorization == null ? new byte[0] : authorization.getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(expectedBasic, given)) {
            throw new ProtocolException("invalid_client", "client authentication failed");
        }
        if (actorToken == null || actorToken.isBlank()) {
            throw new ProtocolException("invalid_request", "actor_token is required");
        }
        JWTClaimsSet claims = tokens.verify(actorToken);
        try {
            if (!agentClientId.equals(claims.getStringClaim("azp"))) {
                throw new ProtocolException("invalid_token", "the actor token was not issued for agent sign-in");
            }
            String name = claims.getStringClaim("preferred_username");
            if (name == null || name.isBlank()) {
                throw new ProtocolException("invalid_token", "the actor token names no user");
            }
            return new Actor(name, clientId);
        } catch (ParseException e) {
            throw new ProtocolException("invalid_token", "the actor token is not valid");
        }
    }
}
